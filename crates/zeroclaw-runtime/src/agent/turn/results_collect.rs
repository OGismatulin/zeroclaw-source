//! Results collection: build per-tool outputs (with receipts and truncation),
//! feed the pattern-based loop detector, and run the time-gated
//! identical-output abort.

use crate::agent::history::{append_or_merge_system_message, truncate_tool_result_with_metadata};
use crate::agent::loop_detector::LoopDetector;
use crate::agent::tool_execution::ToolExecutionOutcome;
use anyhow::Result;
use std::collections::HashSet;
use std::fmt::Write;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroclaw_api::media::RenderedMarker;
use zeroclaw_api::turn_stop::{TurnStop, TurnStopCode};
use zeroclaw_config::schema::PacingConfig;
use zeroclaw_providers::ChatMessage;
use zeroclaw_tool_call_parser::ParsedToolCall;

/// True only when `cmd` is a bare wait with no other side effects:
/// `python[3] -c "import time; time.sleep(N)"` (the form the runtime agent can
/// actually run) or `sleep N` (defense-in-depth; bare `sleep` is policy-blocked
/// for the agent). Anything with extra statements/commands is NOT a pure sleep,
/// so real loops around sleeps stay detectable. Deliberately does not match
/// exotic phrasings (e.g. `import time as t`) — those fall back to detection;
/// the stopgap sleep-bump keeps their frequency low. See design §4/§8.
fn is_pure_sleep_command(cmd: &str) -> bool {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(
            r#"^\s*(sleep\s+\d+(\.\d+)?|python3?\s+-c\s+["']\s*import time\s*;\s*time\.sleep\(\s*\d+(\.\d+)?\s*\)\s*["'])\s*$"#,
        )
        .expect("static sleep-command regex is valid")
    });
    re.is_match(cmd)
}

/// A tool call that is *waiting for* async work rather than *doing* work.
/// Polling a background delegate legitimately repeats these. fork(#42): such a
/// call is fed to the detector as a separator only (`record_wait`) — it never
/// escalates and stays invisible to ping-pong and no-progress, so the
/// 2026-07-11 invariant holds while a wait still breaks someone else's
/// exact-repeat streak. Narrow by design — real work (`delegate` action,
/// arbitrary `shell`) still counts.
fn is_wait_poll_call(tool: &str, args: &serde_json::Value) -> bool {
    match tool {
        "delegate" => matches!(
            args.get("action").and_then(|v| v.as_str()),
            Some("check_result") | Some("list_results")
        ),
        "shell" => args
            .get("command")
            .and_then(|v| v.as_str())
            .is_some_and(is_pure_sleep_command),
        _ => false,
    }
}

/// One tool result of a round as it reaches history: the call id, the
/// verbatim model-facing text, and the attachments the tool declared for it.
/// Nothing is inferred from the text: a bare image path a tool printed is
/// text, not an attachment — the attachment-identity boundary, nothing in
/// tool text promoted unless the tool declared it.
#[derive(Debug, Clone)]
pub(crate) struct ToolRoundResult {
    pub(crate) tool_call_id: Option<String>,
    pub(crate) output: String,
    pub(crate) attachments: Vec<RenderedMarker>,
}

/// One round's collected tool results.
pub(crate) struct CollectedResults {
    /// Per-call results so native-mode history can emit one `role=tool`
    /// message per call with the correct ID, and prompt-mode history can
    /// aggregate the round's attachments into one count header.
    pub(crate) individual_results: Vec<ToolRoundResult>,
    /// XML `<tool_result>` blocks for prompt-mode history.
    pub(crate) tool_results: String,
    /// Concatenated non-ignored outputs feeding the identical-output hash.
    pub(crate) detection_relevant_output: String,
    pub(crate) loop_error: Option<anyhow::Error>,
}

/// Collect this round's tool results (upstream loop body, results-collection
/// section): feed the loop detector (Warning/Block append system messages;
/// Break returns `loop_error`), resolve each result's attachments (the tool's declarations
/// alone), truncate, append receipts, and build the per-call and XML result
/// forms.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_tool_results(
    ordered_results: Vec<Option<(String, Option<String>, ToolExecutionOutcome)>>,
    tool_calls: &[ParsedToolCall],
    history: &mut Vec<ChatMessage>,
    loop_detector: &mut LoopDetector,
    loop_ignore_tools: &HashSet<&str>,
    max_tool_result_chars: usize,
    collected_receipts: Option<&Mutex<Vec<String>>>,
    model: &str,
    iteration: usize,
    turn_id: &str,
) -> Result<CollectedResults> {
    let mut tool_results = String::new();
    let mut individual_results: Vec<ToolRoundResult> = Vec::new();
    let mut detection_relevant_output = String::new();
    let mut loop_error = None;
    // Use enumerate *before* filter_map so result_index stays aligned with
    // tool_calls even when some ordered_results entries are None.
    for (result_index, (tool_name, tool_call_id, outcome)) in ordered_results
        .into_iter()
        .enumerate()
        .filter_map(|(i, opt)| opt.map(|v| (i, v)))
    {
        // fork: bind args before the guard — needed for the wait/poll (#25)
        // exemption as well as the loop detector.
        let args = tool_calls
            .get(result_index)
            .map(|c| &c.arguments)
            .unwrap_or(&serde_json::Value::Null);
        // Skip loop detection for (a) explicitly ignored tools and (b) wait/poll
        // calls that legitimately repeat while polling a background delegate
        // (fork #25). Putting the skip on this guard also skips
        // detection_relevant_output, which is correct (a wait produced no
        // progress signal).
        if !loop_ignore_tools.contains(tool_name.as_str()) && !is_wait_poll_call(&tool_name, args) {
            // Keep failed outputs out of the hash-based identical-output abort
            // (check_identical_output_abort) too, for the same reason the
            // pattern detector below is gated: a burst of identical,
            // argument-independent error strings (rate-limit / action-budget)
            // would otherwise hash identically and hard-abort the turn — the
            // exact misfire upstream 78067a86e8 removes. Successful output still
            // feeds the hash so the #7143 productive-loop guard (identical
            // *successful* output) still aborts.
            if outcome.success {
                detection_relevant_output.push_str(&outcome.output);
            }

            // Feed the pattern-based loop detector with name + args + result —
            // but only for *successful* calls. Failed calls (e.g. rate-limit /
            // action-budget errors, not-found, permission denials) return
            // identical, path-independent error strings; counting them as
            // "no progress" (different args, identical result) escalates a
            // transient, recoverable failure into a hard turn abort and hides
            // the real cause. The detector exists to catch productive-but-stuck
            // loops — identical *successful* output (see #7143) — not walls of
            // identical errors the model can still react to.
            let det_result = if outcome.success {
                loop_detector.record(&tool_name, args, &outcome.output)
            } else {
                crate::agent::loop_detector::LoopDetectionResult::Ok
            };
            match det_result {
                crate::agent::loop_detector::LoopDetectionResult::Ok => {}
                crate::agent::loop_detector::LoopDetectionResult::Warning(ref msg) => {
                    ::zeroclaw_log::record!(
                        WARN,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                            .with_category(::zeroclaw_log::EventCategory::Tool)
                            .with_outcome(::zeroclaw_log::EventOutcome::Unknown)
                            .with_attrs(
                                ::serde_json::json!({"tool": tool_name, "msg": msg.to_string()})
                            ),
                        "loop detector warning"
                    );
                    append_or_merge_system_message(history, format!("[Loop Detection] {msg}"));
                }
                crate::agent::loop_detector::LoopDetectionResult::Block(ref msg) => {
                    ::zeroclaw_log::record!(
                        WARN,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Reject)
                            .with_category(::zeroclaw_log::EventCategory::Tool)
                            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                            .with_attrs(
                                ::serde_json::json!({"tool": tool_name, "msg": msg.to_string()})
                            ),
                        "loop detector blocked tool call"
                    );
                    // Replace the tool output with the block message.
                    // We still continue the loop so the LLM sees the block feedback.
                    append_or_merge_system_message(
                        history,
                        format!("[Loop Detection — BLOCKED] {msg}"),
                    );
                }
                crate::agent::loop_detector::LoopDetectionResult::Break(msg) => {
                    ::zeroclaw_log::record!(
                        WARN,
                        ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                            .with_category(::zeroclaw_log::EventCategory::Tool)
                            .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                            .with_attrs(::serde_json::json!({
                                "model": model,
                                "iteration": iteration + 1,
                                "tool": tool_name,
                                "message": msg,
                                "trace_id": turn_id,
                            })),
                        "loop_detector_circuit_breaker"
                    );
                    loop_error.get_or_insert_with(|| {
                        TurnStop::close_out(
                            TurnStopCode::LoopDetector,
                            format!("Agent loop aborted by loop detector: {msg}"),
                        )
                        .into()
                    });
                }
            }
        }
        // fork(#42): a wait/poll is not a repetition, but it IS a separator.
        // Without this a `query -> sleep -> same query` poll keeps the
        // exact-repeat streak alive across the wait and dies on the fifth poll:
        // incident zc-fa70026b339e4e57 (2026-09-08) killed a chat turn that was
        // waiting for ads to activate. `record_wait` can never escalate and is
        // invisible to ping-pong and no-progress, so the #25 invariant survives;
        // `loop_ignore_tools` entries stay fully invisible, which is what the
        // operator asked for by listing them; only successful calls are fed, for
        // the same reason the branch above is gated on `outcome.success`.
        if !loop_ignore_tools.contains(tool_name.as_str())
            && is_wait_poll_call(&tool_name, args)
            && outcome.success
        {
            loop_detector.record_wait(&tool_name, args, &outcome.output);
        }

        // Attachments are the tool's declarations alone: nothing in the
        // output text is promoted, so a shell result that prints an image
        // path stays text and attaches nothing.
        let attachments = outcome.attachments.clone();
        let truncation = truncate_tool_result_with_metadata(&outcome.output, max_tool_result_chars);
        if truncation.was_truncated() {
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                    .with_category(::zeroclaw_log::EventCategory::Tool)
                    .with_outcome(::zeroclaw_log::EventOutcome::Unknown)
                    .with_attrs(::serde_json::json!({
                        "tool_call_id": tool_call_id,
                        "original_bytes": truncation.original_bytes,
                        "retained_bytes": truncation.retained_bytes,
                        "elided_bytes": truncation.elided_bytes,
                        "limit_bytes": max_tool_result_chars,
                    })),
                "tool_result_truncated"
            );
        }
        let mut result_output = truncation.output;
        // Append HMAC receipt to tool result when receipts are enabled
        if let Some(ref receipt) = outcome.receipt {
            ::zeroclaw_log::record!(
                DEBUG,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Note)
                    .with_category(::zeroclaw_log::EventCategory::Tool)
                    .with_attrs(::serde_json::json!({"tool": tool_name, "receipt": receipt})),
                "Tool receipt generated"
            );
            result_output = format!("{result_output}\n\n[receipt: {receipt}]");
            if let Some(store) = collected_receipts
                && let Ok(mut v) = store.lock()
            {
                v.push(format!("{tool_name}: {receipt}"));
            }
        }
        individual_results.push(ToolRoundResult {
            tool_call_id,
            output: result_output.clone(),
            attachments,
        });
        let _ = writeln!(
            tool_results,
            "<tool_result name=\"{}\">\n{}\n</tool_result>",
            tool_name, result_output
        );
    }

    Ok(CollectedResults {
        individual_results,
        tool_results,
        detection_relevant_output,
        loop_error,
    })
}

/// Time-gated identical-output abort (upstream loop body): when
/// `pacing.loop_detection_min_elapsed_secs` has elapsed, hash the
/// detection-relevant output and bail after 3+ consecutive identical rounds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_identical_output_abort(
    detection_relevant_output: &str,
    loop_started_at: Instant,
    pacing: &PacingConfig,
    consecutive_identical_outputs: &mut usize,
    last_tool_output_hash: &mut Option<u64>,
    model: &str,
    iteration: usize,
    turn_id: &str,
) -> Result<()> {
    let loop_detection_active = match pacing.loop_detection_min_elapsed_secs {
        Some(min_secs) => loop_started_at.elapsed() >= Duration::from_secs(min_secs),
        None => false, // disabled when not configured (backwards compatible)
    };

    if loop_detection_active && !detection_relevant_output.is_empty() {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        detection_relevant_output.hash(&mut hasher);
        let current_hash = hasher.finish();

        if *last_tool_output_hash == Some(current_hash) {
            *consecutive_identical_outputs += 1;
        } else {
            *consecutive_identical_outputs = 0;
            *last_tool_output_hash = Some(current_hash);
        }

        // Bail if we see 3+ consecutive identical tool outputs (clear runaway).
        if *consecutive_identical_outputs >= 3 {
            ::zeroclaw_log::record!(
                WARN,
                ::zeroclaw_log::Event::new(module_path!(), ::zeroclaw_log::Action::Fail)
                    .with_category(::zeroclaw_log::EventCategory::Tool)
                    .with_outcome(::zeroclaw_log::EventOutcome::Failure)
                    .with_attrs(::serde_json::json!({
                        "model": model,
                        "iteration": iteration + 1,
                        "consecutive_identical": *consecutive_identical_outputs,
                        "trace_id": turn_id,
                    })),
                "tool_loop_identical_output_abort"
            );
            return Err(TurnStop::close_out(
                TurnStopCode::IdenticalOutput,
                format!(
                    "Agent loop aborted: identical tool output detected {} consecutive times",
                    *consecutive_identical_outputs
                ),
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::loop_detector::LoopDetectorConfig;
    use zeroclaw_api::turn_stop::turn_stop;

    const RATE_LIMIT_ERR: &str = "Rate limit exceeded: too many actions in the last hour";

    // ── fork #25: wait-protocol loop-detector exemption ───────────────────
    #[test]
    fn pure_sleep_command_matches_only_bare_waits() {
        // reachable form (python one-liner)
        assert!(is_pure_sleep_command(
            r#"python3 -c "import time; time.sleep(30)""#
        ));
        assert!(is_pure_sleep_command(
            r#"python -c 'import time; time.sleep(120)'"#
        ));
        assert!(is_pure_sleep_command(
            "  python3 -c \"import time; time.sleep(5)\"  "
        ));
        // defense-in-depth bare sleep
        assert!(is_pure_sleep_command("sleep 30"));
        assert!(is_pure_sleep_command("sleep 0.5"));
        // NOT pure sleeps — must stay detectable
        assert!(!is_pure_sleep_command("ls"));
        assert!(!is_pure_sleep_command("rm -rf /tmp/x"));
        assert!(!is_pure_sleep_command("echo hi; sleep 5"));
        assert!(!is_pure_sleep_command("sleep 5 && do_thing"));
        assert!(!is_pure_sleep_command(
            r#"python3 -c "import os; os.system('x')""#
        ));
        assert!(!is_pure_sleep_command(
            r#"python3 -c "import time; time.sleep(5); hack()""#
        ));
    }

    #[test]
    fn wait_poll_call_covers_delegate_polls_and_sleep_only() {
        use serde_json::json;
        // delegate poll actions -> exempt
        assert!(is_wait_poll_call(
            "delegate",
            &json!({"action": "check_result", "task_id": "t1"})
        ));
        assert!(is_wait_poll_call(
            "delegate",
            &json!({"action": "list_results"})
        ));
        // delegate real work / cancel -> NOT exempt
        assert!(!is_wait_poll_call(
            "delegate",
            &json!({"action": "delegate", "agent": "coder"})
        ));
        assert!(!is_wait_poll_call(
            "delegate",
            &json!({"action": "cancel_task", "task_id": "t1"})
        ));
        assert!(!is_wait_poll_call("delegate", &json!({}))); // absent action == default "delegate"
        // shell: only pure sleeps exempt
        assert!(is_wait_poll_call(
            "shell",
            &json!({"command": r#"python3 -c "import time; time.sleep(30)""#})
        ));
        assert!(!is_wait_poll_call("shell", &json!({"command": "ls -la"})));
        // unrelated tools -> never exempt
        assert!(!is_wait_poll_call("file_read", &json!({"path": "x"})));
    }

    fn detector() -> LoopDetector {
        // Pin the no-progress / ping-pong thresholds to the historical defaults
        // (5 / 4) so these escalation-math tests keep their meaning after the
        // production defaults were raised to 8 / 6.
        LoopDetector::new(crate::agent::loop_detector::LoopDetectorConfig {
            enabled: true,
            window_size: 20,
            max_repeats: 3,
            no_progress_min_calls: 5,
            ping_pong_min_cycles: 4,
        })
    }

    fn run_round(
        det: &mut LoopDetector,
        tool: &str,
        args: serde_json::Value,
        out: &str,
    ) -> anyhow::Result<()> {
        let call = ParsedToolCall {
            name: tool.to_string(),
            arguments: args,
            tool_call_id: None,
        };
        let outcome = ToolExecutionOutcome {
            output: out.to_string(),
            output_data: None,
            success: true,
            error_reason: None,
            duration: std::time::Duration::from_secs(0),
            receipt: None,
            attachments: Vec::new(),
        };
        let ordered = vec![Some((tool.to_string(), Some("id".to_string()), outcome))];
        let mut history = Vec::new();
        let ignore: HashSet<&str> = HashSet::new();
        collect_tool_results(
            ordered,
            std::slice::from_ref(&call),
            &mut history,
            det,
            &ignore,
            8192,
            None,
            "test-model",
            0,
            "test-turn",
        )
        .and_then(|results| results.loop_error.map_or(Ok(()), Err))
    }

    #[test]
    fn polling_a_delegate_does_not_trip_the_circuit_breaker() {
        let mut det = detector();
        for _ in 0..8 {
            run_round(
                &mut det,
                "delegate",
                serde_json::json!({"action": "check_result", "task_id": "t1"}),
                "(no output)",
            )
            .expect("poll must never bail");
            run_round(
                &mut det,
                "shell",
                serde_json::json!({"command": r#"python3 -c "import time; time.sleep(30)""#}),
                "(no output)",
            )
            .expect("sleep must never bail");
        }
    }

    // fork(#42): a wait is a separator, not a repetition. Only exact-repeat is
    // under test here, so the other two patterns are disabled.
    #[test]
    fn a_wait_separates_an_identical_argument_streak() {
        let mut det = LoopDetector::new(LoopDetectorConfig {
            enabled: true,
            window_size: 20,
            max_repeats: 3,
            no_progress_min_calls: 0,
            ping_pong_min_cycles: 0,
        });
        for round in 1..=8 {
            run_round(
                &mut det,
                "lalafo-db__query",
                serde_json::json!({"sql": "SELECT count(*) FROM ad WHERE user_id = 1"}),
                "rows: 215",
            )
            .unwrap_or_else(|e| panic!("round {round}: poll must survive the wait, got: {e}"));
            run_round(
                &mut det,
                "shell",
                serde_json::json!({"command": r#"python3 -c "import time; time.sleep(90)""#}),
                "(no output)",
            )
            .unwrap_or_else(|e| panic!("round {round}: the wait itself must never bail, got: {e}"));
        }
    }

    // fork(#42) regression: the exempt burst must not become evidence against
    // the first NON-exempt call that follows it. `delegate cancel_task` is the
    // documented end of the wait protocol (ensemble-analysis skill), and with
    // waits recorded as ordinary calls it used to see `delegate` <-> `shell`
    // alternating and bail.
    #[test]
    fn a_delegate_poll_burst_does_not_ping_pong_a_later_real_delegate_call() {
        let mut det = detector(); // ping_pong_min_cycles = 4
        for _ in 0..10 {
            run_round(
                &mut det,
                "delegate",
                serde_json::json!({"action": "check_result", "task_id": "t1"}),
                "(no output)",
            )
            .expect("poll must never bail");
            run_round(
                &mut det,
                "shell",
                serde_json::json!({"command": r#"python3 -c "import time; time.sleep(180)""#}),
                "(no output)",
            )
            .expect("sleep must never bail");
        }
        run_round(
            &mut det,
            "delegate",
            serde_json::json!({"action": "cancel_task", "task_id": "t1"}),
            "cancelled",
        )
        .expect("ending the wait protocol must not trip the ping-pong breaker");
    }

    // fork(#42) regression for DV-34269: sleeps return "(no output)" and the
    // agent varies their duration, so as ordinary records they are exactly the
    // "different args, identical result" shape no-progress hunts for.
    #[test]
    fn sleeps_do_not_count_as_no_progress_for_a_later_silent_shell() {
        let mut det = detector(); // no_progress_min_calls = 5
        for secs in [120, 60, 30, 90, 45, 15, 75, 20, 150] {
            run_round(
                &mut det,
                "shell",
                serde_json::json!({"command": format!(r#"python3 -c "import time; time.sleep({secs})""#)}),
                "(no output)",
            )
            .expect("sleep must never bail");
        }
        run_round(
            &mut det,
            "shell",
            serde_json::json!({"command": "ls artifacts"}),
            "(no output)",
        )
        .expect("a silent real shell call after waits must not be no-progress");
    }

    // fork(#42): a wait-separated poll is bounded by max_tool_iterations and the
    // turn timeout, NOT by the loop detector — the same place the delegate wait
    // protocol has been since 2026-07-11. This test pins that as a decision: it
    // goes red the moment someone lets waits back into ping-pong.
    #[test]
    fn an_endless_wait_separated_poll_is_bounded_only_by_the_iteration_budget() {
        let mut det = LoopDetector::new(LoopDetectorConfig::default());
        for round in 1..=20 {
            run_round(
                &mut det,
                "lalafo-db__query",
                serde_json::json!({"sql": "SELECT 1"}),
                "rows: 1",
            )
            .unwrap_or_else(|e| {
                panic!("round {round}: the detector must not bound this, got: {e}")
            });
            run_round(
                &mut det,
                "shell",
                serde_json::json!({"command": "sleep 30"}),
                "(no output)",
            )
            .unwrap_or_else(|e| panic!("round {round}: the wait itself must never bail, got: {e}"));
        }
    }

    #[test]
    fn a_real_identical_result_loop_is_still_blocked() {
        let mut det = detector();
        let mut verdict = crate::agent::loop_detector::LoopDetectionResult::Ok;
        for i in 0..8 {
            // real work: shell with a non-sleep command, DIFFERENT args each
            // round, IDENTICAL output -> detect_no_progress must fire.
            verdict = det.record(
                "shell",
                &serde_json::json!({"command": format!("ls /x/{i}")}),
                "same output",
            );
        }
        assert!(
            matches!(
                verdict,
                crate::agent::loop_detector::LoopDetectionResult::Block(_)
            ),
            "real no-progress loop must still be blocked"
        );
    }

    // ── upstream 78067a86e8: failed tool results are not no-progress ──────
    fn outcome(output: &str, success: bool) -> ToolExecutionOutcome {
        ToolExecutionOutcome {
            output: output.to_string(),
            success,
            error_reason: if success {
                None
            } else {
                Some(output.to_string())
            },
            duration: Duration::from_millis(1),
            receipt: None,
            output_data: None,
            attachments: Vec::new(),
        }
    }

    /// Run one results-collection pass over `n` `file_read` calls that each use
    /// different args but return an identical `output` string, with the given
    /// `success` flag.
    fn run_with_limit(
        n: usize,
        output: &str,
        success: bool,
        max_tool_result_chars: usize,
    ) -> Result<(CollectedResults, Vec<ChatMessage>)> {
        // Historical no-progress threshold (5) so `run(8, ...)` still trips the
        // breaker after the production default was raised to 8.
        let mut detector = LoopDetector::new(LoopDetectorConfig {
            no_progress_min_calls: 5,
            ping_pong_min_cycles: 4,
            ..LoopDetectorConfig::default()
        });
        let ignore: HashSet<&str> = HashSet::new();
        let mut history: Vec<ChatMessage> = Vec::new();
        let mut tool_calls: Vec<ParsedToolCall> = Vec::new();
        let mut ordered: Vec<Option<(String, Option<String>, ToolExecutionOutcome)>> = Vec::new();
        for i in 0..n {
            tool_calls.push(ParsedToolCall {
                name: "file_read".to_string(),
                arguments: serde_json::json!({ "path": format!("file_{i}.rs") }),
                tool_call_id: None,
            });
            ordered.push(Some((
                "file_read".to_string(),
                None,
                outcome(output, success),
            )));
        }
        let mut collected = collect_tool_results(
            ordered,
            &tool_calls,
            &mut history,
            &mut detector,
            &ignore,
            max_tool_result_chars,
            None,
            "test-model",
            0,
            "turn-test",
        )?;
        match collected.loop_error.take() {
            Some(error) => Err(error),
            None => Ok((collected, history)),
        }
    }

    fn run(n: usize, output: &str, success: bool) -> Result<(CollectedResults, Vec<ChatMessage>)> {
        run_with_limit(n, output, success, 10_000)
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn truncation_emits_content_free_measurements() {
        let _writer_guard = zeroclaw_log::__private_test_writer_lock();
        let _hook_guard = zeroclaw_log::__private_test_hook_lock();
        zeroclaw_log::try_install_capture_subscriber();
        let mut rx = zeroclaw_log::subscribe_or_install();

        while rx.try_recv().is_ok() {}
        run_with_limit(1, &"x".repeat(100), true, 30).unwrap();

        let record = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                match rx.recv().await {
                    Ok(value)
                        if value.get("message").and_then(|v| v.as_str())
                            == Some("tool_result_truncated") =>
                    {
                        break value;
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        panic!("broadcast closed before truncation record arrived")
                    }
                }
            }
        })
        .await
        .expect("truncation record should arrive");

        let attrs = record.get("attributes").expect("record carries attributes");
        assert_eq!(
            attrs.get("original_bytes").and_then(|v| v.as_u64()),
            Some(100)
        );
        assert_eq!(
            attrs.get("retained_bytes").and_then(|v| v.as_u64()),
            Some(30)
        );
        assert_eq!(attrs.get("elided_bytes").and_then(|v| v.as_u64()), Some(70));
        assert_eq!(attrs.get("limit_bytes").and_then(|v| v.as_u64()), Some(30));

        assert!(
            attrs.get("output").is_none(),
            "logs must not retain tool output"
        );
    }

    #[test]
    fn failed_tool_results_do_not_trip_no_progress_breaker() {
        // Many failed reads (different paths, identical rate-limit error) must
        // NOT abort the turn: a recoverable rate-limit/budget error is not a
        // "no progress" exploration loop. Regression for the circuit breaker
        // firing on `file_read` "called N times ... identical results".
        assert!(run(8, RATE_LIMIT_ERR, false).is_ok());
    }

    #[test]
    fn graylog_count_zero_batches_do_not_trip_no_progress_circuit_breaker() {
        let mut detector = LoopDetector::new(LoopDetectorConfig {
            window_size: 20,
            no_progress_min_calls: 15,
            ping_pong_min_cycles: 20,
            ..LoopDetectorConfig::default()
        });
        let ignore: HashSet<&str> = HashSet::new();
        let mut history: Vec<ChatMessage> = Vec::new();
        let zero = r#"{"content":[{"text":"{\"total_results\": 0, \"time_range\": null}","type":"text"}]}"#;
        for (iteration, batch_size) in [(0usize, 12usize), (1usize, 6usize)] {
            let mut tool_calls: Vec<ParsedToolCall> = Vec::new();
            let mut ordered: Vec<Option<(String, Option<String>, ToolExecutionOutcome)>> =
                Vec::new();
            for i in 0..batch_size {
                tool_calls.push(ParsedToolCall {
                    name: "graylog__count".to_string(),
                    arguments: serde_json::json!({
                        "query": format!("facility:prod-payment* AND q_{iteration}_{i}"),
                        "range": "90d"
                    }),
                    tool_call_id: None,
                });
                ordered.push(Some((
                    "graylog__count".to_string(),
                    None,
                    outcome(zero, true),
                )));
            }
            let collected = collect_tool_results(
                ordered,
                &tool_calls,
                &mut history,
                &mut detector,
                &ignore,
                10_000,
                None,
                "gpt-6-luna",
                iteration,
                "turn-dv35397",
            )
            .expect("collect_tool_results should succeed");
            assert!(
                collected.loop_error.is_none(),
                "iteration {iteration} unexpectedly tripped circuit breaker"
            );
            assert!(
                history
                    .iter()
                    .all(|m| !m.content.contains("[Loop Detection")),
                "iteration {iteration} unexpectedly injected loop-detector warning/block"
            );
        }
    }

    #[test]
    fn identical_graylog_count_calls_still_trip_exact_repeat_in_results_collect() {
        let mut detector = LoopDetector::new(LoopDetectorConfig {
            window_size: 20,
            max_repeats: 3,
            no_progress_min_calls: 15,
            ping_pong_min_cycles: 20,
            ..LoopDetectorConfig::default()
        });
        let ignore: HashSet<&str> = HashSet::new();
        let mut history: Vec<ChatMessage> = Vec::new();
        let zero = r#"{"content":[{"text":"{\"total_results\": 0, \"time_range\": null}","type":"text"}]}"#;
        let mut tripped = false;
        for iteration in 0..5 {
            let tool_calls = vec![ParsedToolCall {
                name: "graylog__count".to_string(),
                arguments: serde_json::json!({
                    "query": "facility:prod-payment* AND same_query",
                    "range": "7d"
                }),
                tool_call_id: None,
            }];
            let ordered = vec![Some((
                "graylog__count".to_string(),
                None,
                outcome(zero, true),
            ))];
            let collected = collect_tool_results(
                ordered,
                &tool_calls,
                &mut history,
                &mut detector,
                &ignore,
                10_000,
                None,
                "gpt-6-luna",
                iteration,
                "turn-dv35397-exact",
            )
            .expect("collect_tool_results should succeed");
            if let Some(err) = collected.loop_error {
                assert!(
                    err.to_string().contains("identical arguments"),
                    "unexpected error: {err}"
                );
                tripped = true;
                break;
            }
        }
        assert!(
            tripped,
            "identical graylog__count repeats must still trip exact_repeat breaker"
        );
    }

    #[test]
    fn successful_identical_results_block_but_do_not_abort_the_turn() {
        // Identical *successful* output across different args is ambiguous —
        // empty search results and idempotent reads look exactly like this — so
        // the detector blocks and feeds the model a system message, but the turn
        // survives. A genuinely stuck agent still ends at max_tool_iterations.
        let (_, history) = run(8, "byte-identical successful output", true)
            .expect("no-progress must not abort the turn");
        let blocked = history
            .iter()
            .filter(|m| m.content.contains("[Loop Detection — BLOCKED]"))
            .count();
        assert!(
            blocked > 0,
            "expected a BLOCKED system message, got history: {history:?}"
        );
    }

    #[test]
    fn no_progress_never_aborts_however_long_it_runs() {
        // The Block cap holds well past the old Break threshold.
        assert!(run(20, "identical successful output", true).is_ok());
    }

    fn run_hash_path(n: usize, output: &str, success: bool) -> Result<()> {
        // `Some(0)` => loop detection active immediately (`elapsed() >= 0s`).
        let pacing = PacingConfig {
            loop_detection_min_elapsed_secs: Some(0),
            ..PacingConfig::default()
        };
        let loop_started_at = Instant::now();
        let mut consecutive_identical_outputs = 0usize;
        let mut last_tool_output_hash: Option<u64> = None;
        let mut detector = LoopDetector::new(LoopDetectorConfig::default());
        let ignore: HashSet<&str> = HashSet::new();
        for iteration in 0..n {
            let mut history: Vec<ChatMessage> = Vec::new();
            let tool_calls = vec![ParsedToolCall {
                name: "file_read".to_string(),
                arguments: serde_json::json!({ "path": format!("file_{iteration}.rs") }),
                tool_call_id: None,
            }];
            let ordered = vec![Some((
                "file_read".to_string(),
                None,
                outcome(output, success),
            ))];
            let collected = collect_tool_results(
                ordered,
                &tool_calls,
                &mut history,
                &mut detector,
                &ignore,
                10_000,
                None,
                "test-model",
                iteration,
                "turn-test",
            )?;
            if let Some(error) = collected.loop_error {
                return Err(error);
            }
            check_identical_output_abort(
                &collected.detection_relevant_output,
                loop_started_at,
                &pacing,
                &mut consecutive_identical_outputs,
                &mut last_tool_output_hash,
                "test-model",
                iteration,
                "turn-test",
            )?;
        }
        Ok(())
    }

    #[test]
    fn failed_identical_outputs_do_not_trip_hash_based_abort() {
        assert!(run_hash_path(8, RATE_LIMIT_ERR, false).is_ok());
    }

    #[test]
    fn shell_result_printing_an_image_path_declares_no_attachments() {
        // The attachment-identity boundary: nothing in a tool's output is
        // promoted to an attachment unless the tool declared it. A shell
        // result from `cat source.txt` that prints one existing PNG path
        // stays verbatim text with zero attachments.
        let temp = tempfile::tempdir().unwrap();
        let image = temp.path().join("quoted.png");
        std::fs::write(&image, [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n']).unwrap();
        let output = format!("source example: {}", image.display());

        let mut detector = LoopDetector::new(LoopDetectorConfig::default());
        let ignore: HashSet<&str> = HashSet::new();
        let mut history: Vec<ChatMessage> = Vec::new();
        let tool_calls = vec![ParsedToolCall {
            name: "shell".to_string(),
            arguments: serde_json::json!({ "command": "cat source.txt" }),
            tool_call_id: None,
        }];
        let ordered = vec![Some(("shell".to_string(), None, outcome(&output, true)))];
        let collected = collect_tool_results(
            ordered,
            &tool_calls,
            &mut history,
            &mut detector,
            &ignore,
            10_000,
            None,
            "test-model",
            0,
            "turn-test",
        )
        .unwrap();

        assert_eq!(collected.individual_results.len(), 1);
        let result = &collected.individual_results[0];
        assert!(
            result.attachments.is_empty(),
            "a bare image path in tool text must not become an attachment"
        );
        assert_eq!(result.output, output, "the tool text stays verbatim");
        assert!(
            collected
                .tool_results
                .contains(&image.display().to_string()),
            "the path stays visible to the model as text"
        );
    }

    #[test]
    fn loop_detector_break_carries_a_typed_stop() {
        // Identical tool + identical args is the unambiguous pattern; it still
        // breaks, and the bail now carries its code.
        let mut detector = LoopDetector::new(LoopDetectorConfig::default());
        let ignore: HashSet<&str> = HashSet::new();
        let mut history: Vec<ChatMessage> = Vec::new();
        let mut tool_calls: Vec<ParsedToolCall> = Vec::new();
        let mut ordered: Vec<Option<(String, Option<String>, ToolExecutionOutcome)>> = Vec::new();
        for _ in 0..6 {
            tool_calls.push(ParsedToolCall {
                name: "shell".to_string(),
                arguments: serde_json::json!({ "command": "ls" }),
                tool_call_id: None,
            });
            ordered.push(Some(("shell".to_string(), None, outcome("same", true))));
        }
        let err = collect_tool_results(
            ordered,
            &tool_calls,
            &mut history,
            &mut detector,
            &ignore,
            10_000,
            None,
            "test-model",
            0,
            "turn-test",
        );
        let err = err
            .expect("collection keeps the round's results")
            .loop_error
            .expect("identical tool+args must break the turn");

        assert_eq!(
            turn_stop(&err).expect("break must be typed").code,
            TurnStopCode::LoopDetector
        );
        assert!(
            err.to_string()
                .starts_with("Agent loop aborted by loop detector:"),
            "the message must not change: {err}"
        );
    }

    #[test]
    fn identical_output_abort_carries_a_typed_stop() {
        let err = run_hash_path(8, "byte-identical successful output", true)
            .expect_err("identical successful output must abort");
        assert_eq!(
            turn_stop(&err).expect("abort must be typed").code,
            TurnStopCode::IdenticalOutput
        );
        assert!(
            err.to_string()
                .starts_with("Agent loop aborted: identical tool output detected"),
            "the message must not change: {err}"
        );
    }

    #[test]
    fn a_plain_error_stays_untyped_for_the_string_fallback() {
        assert!(turn_stop(&anyhow::Error::msg("upstream returned 500")).is_none());
    }
}
