mod delegate_terminal {
    use super::*;

    struct Trace {
        session: String,
        events: tokio::sync::broadcast::Receiver<serde_json::Value>,
        previous_hook: Option<zeroclaw_log::LogBroadcastSender>,
        scoped: Vec<serde_json::Value>,
    }

    impl Trace {
        fn new() -> Self {
            zeroclaw_log::try_install_capture_subscriber();
            let previous_hook = zeroclaw_log::current_broadcast_hook();
            let (sender, events) = tokio::sync::broadcast::channel(65_536);
            zeroclaw_log::set_broadcast_hook(sender);
            Self {
                session: uuid::Uuid::new_v4().to_string(),
                events,
                previous_hook,
                scoped: Vec::new(),
            }
        }

        async fn launch(&self, tool: &DelegateTool) -> String {
            let started =
                zeroclaw_log::scope!(session_key: &self.session, trace_id: "parent-trace" =>
                    scope_delegate_session_key(Some(self.session.clone()),
                        tool.execute(json!({"agent":"target","prompt":"task","background":true})))
                )
                .await
                .unwrap();
            assert!(started.success, "{started:?}");
            started
                .output
                .lines()
                .find_map(|line| line.strip_prefix("task_id: "))
                .unwrap()
                .into()
        }

        fn collect(&mut self, row: serde_json::Value) {
            if row["zeroclaw"]["session_key"] == self.session {
                self.scoped.push(row);
            }
        }

        async fn observe<F: std::future::Future>(&mut self, future: F) -> F::Output {
            tokio::pin!(future);
            loop {
                tokio::select! {
                    result = &mut future => return result,
                    row = self.events.recv() => self.collect(row.expect("trace capture failed")),
                }
            }
        }

        fn drain(&mut self) -> Vec<serde_json::Value> {
            loop {
                match self.events.try_recv() {
                    Ok(row) => self.collect(row),
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                        return std::mem::take(&mut self.scoped);
                    }
                    Err(e) => panic!("trace capture failed: {e}"),
                }
            }
        }
    }

    impl Drop for Trace {
        fn drop(&mut self) {
            restore_hook(self.previous_hook.take());
        }
    }

    fn restore_hook(prior: Option<zeroclaw_log::LogBroadcastSender>) {
        match prior {
            Some(sender) => zeroclaw_log::set_broadcast_hook(sender),
            None => zeroclaw_log::clear_broadcast_hook(),
        }
    }

    #[test]
    fn background_cancel_capture_preserves_scoped_rows_under_log_pressure() {
        let _guard = zeroclaw_log::__private_test_hook_lock();
        let _restore = scopeguard::guard(zeroclaw_log::current_broadcast_hook(), restore_hook);
        let (small, _receiver) = tokio::sync::broadcast::channel(2);
        zeroclaw_log::set_broadcast_hook(small.clone());
        let mut trace = Trace::new();
        let sender = zeroclaw_log::current_broadcast_hook().unwrap();
        let scoped = json!({"zeroclaw":{"session_key":trace.session}, "message":"turn_cancelled"});
        sender.send(scoped.clone()).unwrap();
        for _ in 0..4096 {
            sender.send(serde_json::Value::Null).unwrap();
        }
        let mut second = scoped.clone();
        second["sequence"] = json!(2);
        sender.send(second.clone()).unwrap();
        assert_eq!(trace.drain(), [scoped, second]);
        drop(trace);
        assert!(small.same_channel(&zeroclaw_log::current_broadcast_hook().unwrap()));
    }

    fn child_id(rows: &[serde_json::Value]) -> &str {
        let start = rows
            .iter()
            .find(|row| row["message"] == "llm_request")
            .expect("child llm_request");
        let id = start["attributes"]["trace_id"]
            .as_str()
            .expect("child trace_id");
        uuid::Uuid::parse_str(id).unwrap();
        assert_eq!(start["trace_id"], id);
        id
    }

    fn terminals(rows: &[serde_json::Value]) -> Vec<(&str, Option<&str>)> {
        rows.iter()
            .filter_map(|row| {
                let message = row["message"].as_str()?;
                matches!(
                    message,
                    "turn_cancelled" | "turn_error" | "turn_final_response"
                )
                .then(|| {
                    assert_eq!(row["trace_id"], row["attributes"]["trace_id"]);
                    (message, row["trace_id"].as_str())
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn background_cancel_emits_child_turn_terminal() {
        let _guard = zeroclaw_log::__private_test_hook_lock();
        let mut trace = Trace::new();
        let (server, requests) = start_slow_chat_server(Duration::from_secs(10)).await;
        let fixture = delegate_memory_fixture(Some(server.uri.clone())).await;
        let id = trace.launch(&fixture.tool).await;
        trace
            .observe(tokio::time::timeout(Duration::from_secs(3), async {
                while requests.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            }))
            .await
            .unwrap();
        let started = trace.drain();
        let turn = child_id(&started);
        assert!(terminals(&started).is_empty());

        // The worker's single-threaded executor cannot poll the child until this thread yields.
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            let result = zeroclaw_log::scope!(session_key: &trace.session =>
                                fixture.tool.execute(json!({"action":"cancel_task","task_id":id}))
                            )
                            .await
                            .unwrap();
                            assert!(result.success, "{result:?}");
                        });
                })
                .join()
                .unwrap()
        });
        assert!(
            terminals(&trace.drain()).is_empty(),
            "cancel request prematurely closed a live future"
        );
        trace
            .observe(tokio::time::timeout(Duration::from_secs(3), async {
                while DelegateTool::background_task_cancels()
                    .lock()
                    .contains_key(&id)
                {
                    tokio::task::yield_now().await;
                }
            }))
            .await
            .unwrap();
        assert_eq!(terminals(&trace.drain()), [("turn_cancelled", Some(turn))]);
        server._task.abort();
    }

    async fn assert_settled_trace(
        server: LocalChatServer,
        timeout: Option<u64>,
        max_iterations: usize,
        state: BackgroundTaskStatus,
        message: &str,
    ) {
        let mut trace = Trace::new();
        let fixture = delegate_memory_fixture(Some(server.uri.clone())).await;
        let mut config = (**fixture.tool.root_config.as_ref().unwrap()).clone();
        let runtime = config.runtime_profiles.get_mut("agentic_test").unwrap();
        runtime.agentic_timeout_secs = timeout;
        runtime.max_tool_iterations = max_iterations;
        let tool = fixture
            .tool
            .with_runtime_profiles(config.runtime_profiles.clone())
            .with_root_config(Arc::new(config));
        let id = trace.launch(&tool).await;
        let result = trace
            .observe(wait_for_terminal_background_result(
                &fixture.workspace_dir,
                &id,
            ))
            .await;
        assert_eq!(result.status, state, "{result:?}");
        if timeout.is_some() {
            assert!(result.error.as_deref().unwrap().contains("timed out"));
        }
        let rows = trace.drain();
        assert_eq!(terminals(&rows), [(message, Some(child_id(&rows)))]);
        let terminal = rows.iter().find(|row| row["message"] == message).unwrap();
        assert_eq!(terminal["zeroclaw"]["runtime_profile"], "agentic_test");
        if message == "turn_final_response" && max_iterations == 5 {
            assert_eq!(terminal["attributes"]["iteration"], 1);
            assert_eq!(terminal["attributes"]["text"], "finished");
        }
        server._task.abort();
    }

    #[tokio::test]
    async fn background_cancel_timeout_and_error_emit_child_turn_terminal() {
        let _guard = zeroclaw_log::__private_test_hook_lock();
        let (slow, _) = start_slow_chat_server(Duration::from_secs(10)).await;
        assert_settled_trace(slow, Some(1), 5, BackgroundTaskStatus::Failed, "turn_error").await;
        let (failed, attempts) = start_failing_chat_server(401).await;
        assert_settled_trace(failed, None, 5, BackgroundTaskStatus::Failed, "turn_error").await;
        assert!(attempts.load(std::sync::atomic::Ordering::SeqCst) > 0);
    }

    #[tokio::test]
    async fn background_cancel_success_has_single_terminal() {
        let _guard = zeroclaw_log::__private_test_hook_lock();
        let normal = start_final_chat_server(vec!["finished"]).await;
        assert_settled_trace(
            normal,
            None,
            5,
            BackgroundTaskStatus::Completed,
            "turn_final_response",
        )
        .await;
        let finalized = start_memory_tool_chat_server("key", "done").await;
        assert_settled_trace(
            finalized,
            None,
            2,
            BackgroundTaskStatus::Completed,
            "turn_final_response",
        )
        .await;
    }
}
