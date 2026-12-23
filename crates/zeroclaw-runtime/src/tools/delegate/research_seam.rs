#[cfg(unix)]
mod research_seam {
    use super::*;
    use crate::agent::tool_execution::RESEARCH_SHELL_ALLOWED;
    use crate::platform::NativeRuntime;
    use crate::tools::ShellTool;

    #[tokio::test]
    #[ignore = "requires the matching integration checkout in ZEROCLAW_JIRA_RESEARCH_INTEGRATION"]
    async fn synthetic_auto_run_claims_and_binds_through_native_shell() {
        let integration = PathBuf::from(
            std::env::var_os("ZEROCLAW_JIRA_RESEARCH_INTEGRATION").expect("integration checkout"),
        );
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().canonicalize().unwrap();
        let skills = workspace.join("skills");
        std::fs::create_dir(&skills).unwrap();
        for skill in [
            "jira",
            "ensemble-analysis",
            "lalafo-kube",
            "graylog-search",
            "lalafo-db",
            "lalafo-prometheus",
            "influx-metrics",
        ] {
            assert!(
                std::process::Command::new("cp")
                    .args(["-R"])
                    .arg(integration.join("workspace/skills").join(skill))
                    .arg(&skills)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::fs::File::create(workspace.join(".jira-research-dispatch-fixture")).unwrap();
        let fixture = std::process::Command::new("python3")
            .arg(integration.join("tests/fixtures/jira_research_dispatch.py"))
            .current_dir(&workspace)
            .output()
            .unwrap();
        assert!(fixture.status.success(), "{}", String::from_utf8_lossy(&fixture.stderr));
        let fixture: serde_json::Value = serde_json::from_slice(&fixture.stdout).unwrap();
        let agent = fixture["agent"].as_str().unwrap();
        let security = Arc::new(SecurityPolicy {
            workspace_dir: workspace.clone(),
            allowed_commands: vec!["python3".into()],
            auto_approve: vec!["shell".into(), "delegate".into()],
            ..(*security_allowing()).clone()
        });
        let shell: Arc<dyn Tool> = Arc::new(ShellTool::new(
            security.clone(),
            Arc::new(NativeRuntime::new()),
        ));
        let tool = DelegateTool::new(
            HashMap::from([(
                agent.to_owned(),
                AliasedAgentConfig {
                    model_provider: "fixture-no-provider.fixture".into(),
                    ..Default::default()
                },
            )]),
            None,
            security,
        )
        .with_workspace_dir(workspace.clone())
        .with_parent_tools(Arc::new(RwLock::new(vec![shell])));
        let tool = with_in_memory_task_store(tool);

        let args = fixture["dispatch"].clone();
        let execute = || RESEARCH_SHELL_ALLOWED.scope(true, tool.execute(args.clone()));
        let (first, second) = tokio::join!(execute(), execute());
        let receipts = [first.unwrap(), second.unwrap()].map(|result| {
            serde_json::from_str::<serde_json::Value>(&result.output.to_string()).unwrap()
        });
        let bound = receipts.iter().find(|receipt| receipt["status"] == "bound").unwrap();
        let second = receipts.iter().find(|receipt| receipt["status"] != "bound").unwrap();
        assert!(matches!(second["status"].as_str(), Some("pending_reconcile" | "already_bound")));
        let delegate_id = bound["delegate_task_id"].as_str().unwrap();
        let run: serde_json::Value = serde_json::from_slice(
            &std::fs::read(workspace.join(fixture["run_path"].as_str().unwrap())).unwrap(),
        )
        .unwrap();
        let records = run["aux_tasks"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["task_id"], args["prepared_task_id"]);
        assert_eq!(records[0]["delegate_task_id"], delegate_id);

        let result = wait_for_terminal_background_result(&tool, delegate_id).await;
        assert_eq!(result.prompt_sha256.as_deref(), fixture["expected_sha256"].as_str());
        assert_eq!(
            std::fs::read_dir(workspace.join("delegate_results"))
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| {
                    std::fs::read(entry.path()).is_ok_and(|bytes| {
                        serde_json::from_slice::<serde_json::Value>(&bytes)
                            .is_ok_and(|flat| flat["agent"] == agent)
                    })
                })
                .count(),
            1
        );

        let next = std::process::Command::new("python3")
            .arg("skills/jira/scripts/jira_analysis_run.py")
            .args(["advance", "--run-id", args["run_id"].as_str().unwrap(), "--attempt", "1"])
            .current_dir(&workspace)
            .output()
            .unwrap();
        assert!(next.status.success(), "{}", String::from_utf8_lossy(&next.stderr));
        let next: serde_json::Value = serde_json::from_slice(&next.stdout).unwrap();
        assert!(matches!(next["action"].as_str(), Some("wait_background" | "launch_research")));
        assert_ne!(next["prepared_task_id"], args["prepared_task_id"]);
    }
}
