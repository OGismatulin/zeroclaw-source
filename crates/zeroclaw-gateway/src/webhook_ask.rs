use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use zeroclaw_api::channel::{Channel, ChannelMessage, SendMessage};

static NEXT_ASK_ID: AtomicU64 = AtomicU64::new(1);
const BIND_GRACE: Duration = Duration::from_secs(5);

pub struct PendingAsk {
    pub id: u64,
    pub reserved_at: Instant,
    pub tx: Option<tokio::sync::mpsc::Sender<ChannelMessage>>,
}

impl PendingAsk {
    fn is_live(&self) -> bool {
        match &self.tx {
            Some(tx) => !tx.is_closed(),
            None => self.reserved_at.elapsed() < BIND_GRACE,
        }
    }
}

pub type WebhookAsks = Arc<Mutex<HashMap<String, PendingAsk>>>;

fn lock(asks: &WebhookAsks) -> MutexGuard<'_, HashMap<String, PendingAsk>> {
    asks.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn deliver_ask_answer(asks: &WebhookAsks, session_id: &str, text: &str) -> bool {
    let bound = {
        let mut map = lock(asks);
        let live = map
            .get(session_id)
            .is_some_and(|p| p.tx.as_ref().is_some_and(|tx| !tx.is_closed()));
        if live { map.remove(session_id) } else { None }
    };
    let Some(PendingAsk {
        id, tx: Some(tx), ..
    }) = bound
    else {
        return false;
    };
    tx.try_send(ChannelMessage {
        id: format!("webhook-ask-{id}"),
        sender: session_id.to_string(),
        reply_target: session_id.to_string(),
        content: text.to_string(),
        channel: "webhook".into(),
        ..ChannelMessage::default()
    })
    .is_ok()
}

pub(crate) struct WebhookAskChannel {
    asks: WebhookAsks,
    session_id: String,
}

impl WebhookAskChannel {
    pub(crate) fn new(asks: WebhookAsks, session_id: String) -> Self {
        Self { asks, session_id }
    }
}

impl ::zeroclaw_api::attribution::Attributable for WebhookAskChannel {
    fn role(&self) -> ::zeroclaw_api::attribution::Role {
        ::zeroclaw_api::attribution::Role::Channel(
            ::zeroclaw_api::attribution::ChannelKind::Webhook,
        )
    }
    fn alias(&self) -> &str {
        "webhook"
    }
}

struct PendingAskGuard {
    asks: WebhookAsks,
    session_id: String,
    id: u64,
}

impl Drop for PendingAskGuard {
    fn drop(&mut self) {
        let mut map = lock(&self.asks);
        if map.get(&self.session_id).is_some_and(|p| p.id == self.id) {
            map.remove(&self.session_id);
        }
    }
}

#[async_trait]
impl Channel for WebhookAskChannel {
    fn name(&self) -> &str {
        "webhook"
    }

    async fn send(&self, message: &SendMessage) -> anyhow::Result<()> {
        if !message.recipient.is_empty() {
            return Err(anyhow::Error::msg(
                "the webhook channel only carries ask_user questions",
            ));
        }
        let id = NEXT_ASK_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = lock(&self.asks);
            if map.get(&self.session_id).is_some_and(PendingAsk::is_live) {
                return Err(anyhow::Error::msg(
                    "another ask_user question is already waiting in this session",
                ));
            }
            map.insert(
                self.session_id.clone(),
                PendingAsk {
                    id,
                    reserved_at: Instant::now(),
                    tx: None,
                },
            );
        }
        zeroclaw_runtime::observability::runtime_trace::record_event(
            "ask_user_question",
            Some("webhook"),
            None,
            None,
            None,
            None,
            None,
            serde_json::json!({
                "session_id": self.session_id,
                "ask_id": id,
                "text": message.content,
            }),
        );
        Ok(())
    }

    async fn listen(&self, tx: tokio::sync::mpsc::Sender<ChannelMessage>) -> anyhow::Result<()> {
        let id = {
            let mut map = lock(&self.asks);
            let Some(pending) = map.get_mut(&self.session_id).filter(|p| p.tx.is_none()) else {
                return Err(anyhow::Error::msg(
                    "no reserved ask_user question in this session",
                ));
            };
            pending.tx = Some(tx.clone());
            pending.id
        };
        let _guard = PendingAskGuard {
            asks: self.asks.clone(),
            session_id: self.session_id.clone(),
            id,
        };
        tx.closed().await;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) async fn wait_bound(asks: &WebhookAsks, session_id: &str) {
    for _ in 0..400 {
        if lock(asks).get(session_id).is_some_and(|p| p.tx.is_some()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("ask_user listener never bound");
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroclaw_api::tool::Tool;
    use zeroclaw_runtime::tools::AskUserTool;

    fn question() -> SendMessage {
        SendMessage::new("**Q?**", "")
    }

    fn question_events(path: &std::path::Path, session_id: &str) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|ev| {
                ev["event_type"] == "ask_user_question" && ev["payload"]["session_id"] == session_id
            })
            .collect()
    }

    fn install_trace(dir: &std::path::Path) -> std::path::PathBuf {
        use zeroclaw_config::schema::{LogPersistence, ObservabilityConfig};
        let path = dir.join("trace.jsonl");
        let cfg = ObservabilityConfig {
            log_persistence: LogPersistence::Rolling,
            log_persistence_path: path.to_string_lossy().into_owned(),
            log_persistence_max_entries: 1000,
            ..ObservabilityConfig::default()
        };
        zeroclaw_runtime::observability::runtime_trace::init_from_config(&cfg, dir);
        path
    }

    #[tokio::test]
    async fn webhook_ask_answer_reaches_waiting_tool() {
        let asks: WebhookAsks = Arc::default();
        let ch = WebhookAskChannel::new(asks.clone(), "tg_user_1".into());
        ch.send(&question()).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let listen = zeroclaw_spawn::spawn!(async move { ch.listen(tx).await });
        wait_bound(&asks, "tg_user_1").await;
        assert!(deliver_ask_answer(&asks, "tg_user_1", "2"));
        assert_eq!(rx.recv().await.unwrap().content, "2");
        listen.abort();
    }

    #[tokio::test]
    async fn webhook_ask_dropped_tool_clears_registration() {
        let asks: WebhookAsks = Arc::default();
        let ch = WebhookAskChannel::new(asks.clone(), "tg_user_1".into());
        ch.send(&question()).await.unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let listen = zeroclaw_spawn::spawn!(async move { ch.listen(tx).await });
        wait_bound(&asks, "tg_user_1").await;
        drop(rx);
        tokio::time::timeout(Duration::from_secs(2), listen)
            .await
            .expect("listener must exit")
            .unwrap()
            .unwrap();
        assert!(lock(&asks).is_empty());
        assert!(!deliver_ask_answer(&asks, "tg_user_1", "late"));
    }

    #[tokio::test]
    async fn webhook_ask_second_question_rejected_before_publish() {
        let _writer_guard = zeroclaw_log::__private_test_writer_lock();
        let tmp = tempfile::tempdir().unwrap();
        let trace = install_trace(tmp.path());
        let asks: WebhookAsks = Arc::default();
        let first = WebhookAskChannel::new(asks.clone(), "tg_user_second".into());
        let second = WebhookAskChannel::new(asks.clone(), "tg_user_second".into());
        first.send(&question()).await.unwrap();
        assert!(second.send(&question()).await.is_err());
        let published = question_events(&trace, "tg_user_second");
        assert_eq!(
            published.len(),
            1,
            "a rejected question must not be published"
        );
        assert_eq!(published[0]["payload"]["session_id"], "tg_user_second");
        assert_eq!(published[0]["payload"]["text"], "**Q?**");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn webhook_ask_concurrent_questions_publish_exactly_one() {
        let _writer_guard = zeroclaw_log::__private_test_writer_lock();
        let tmp = tempfile::tempdir().unwrap();
        let trace = install_trace(tmp.path());
        let asks: WebhookAsks = Arc::default();
        let senders: Vec<_> = (0..8)
            .map(|_| {
                let ch = WebhookAskChannel::new(asks.clone(), "tg_user_concurrent".into());
                zeroclaw_spawn::spawn!(async move { ch.send(&question()).await.is_ok() })
            })
            .collect();
        let mut accepted = 0;
        for sender in senders {
            if sender.await.unwrap() {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 1);
        assert_eq!(question_events(&trace, "tg_user_concurrent").len(), 1);
    }

    #[tokio::test]
    async fn webhook_ask_unbound_reservation_expires() {
        let asks: WebhookAsks = Arc::default();
        let first = WebhookAskChannel::new(asks.clone(), "tg_user_1".into());
        first.send(&question()).await.unwrap();
        lock(&asks).get_mut("tg_user_1").unwrap().reserved_at =
            Instant::now() - BIND_GRACE - Duration::from_secs(1);
        let second = WebhookAskChannel::new(asks.clone(), "tg_user_1".into());
        second.send(&question()).await.unwrap();
    }

    #[tokio::test]
    async fn webhook_ask_channel_rejects_addressed_messages() {
        let asks: WebhookAsks = Arc::default();
        let ch = WebhookAskChannel::new(asks.clone(), "tg_user_1".into());
        assert!(ch.send(&SendMessage::new("hi", "someone")).await.is_err());
        assert!(lock(&asks).is_empty());
    }

    fn tool_with_channel(asks: &WebhookAsks) -> AskUserTool {
        let handle = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        handle.write().insert(
            "webhook".to_string(),
            Arc::new(WebhookAskChannel::new(asks.clone(), "tg_user_1".into())) as Arc<dyn Channel>,
        );
        AskUserTool::new(
            Arc::new(zeroclaw_config::policy::SecurityPolicy::default()),
            handle,
        )
    }

    #[tokio::test]
    async fn webhook_ask_tool_end_to_end_with_channel() {
        let asks: WebhookAsks = Arc::default();
        let tool = tool_with_channel(&asks);
        let answerer = asks.clone();
        zeroclaw_spawn::spawn!(async move {
            wait_bound(&answerer, "tg_user_1").await;
            assert!(deliver_ask_answer(&answerer, "tg_user_1", "Только «Авто»"));
        });
        let result = tool
            .execute(serde_json::json!({
                "question": "Какие?",
                "choices": ["Все", "Только «Авто»"],
                "timeout_secs": 5
            }))
            .await
            .unwrap();
        assert!(result.success, "{result:?}");
        assert_eq!(result.output.to_string(), "Только «Авто»");
    }

    #[tokio::test]
    async fn webhook_ask_tool_cancelled_through_select_clears_registration() {
        let asks: WebhookAsks = Arc::default();
        let tool = tool_with_channel(&asks);
        let token = tokio_util::sync::CancellationToken::new();
        let cancel = token.clone();
        let run = zeroclaw_spawn::spawn!(async move {
            tokio::select! {
                () = cancel.cancelled() => None,
                r = tool.execute(serde_json::json!({"question": "Q?", "timeout_secs": 30})) => Some(r),
            }
        });
        wait_bound(&asks, "tg_user_1").await;
        token.cancel();
        assert!(run.await.unwrap().is_none());
        for _ in 0..200 {
            if lock(&asks).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(lock(&asks).is_empty());
        assert!(!deliver_ask_answer(&asks, "tg_user_1", "late"));
    }
}
