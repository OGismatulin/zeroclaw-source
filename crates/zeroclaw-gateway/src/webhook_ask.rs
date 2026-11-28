use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use zeroclaw_api::channel::ChannelMessage;

pub struct PendingAsk {
    pub id: u64,
    pub reserved_at: Instant,
    pub tx: Option<tokio::sync::mpsc::Sender<ChannelMessage>>,
}

pub type WebhookAsks = Arc<Mutex<HashMap<String, PendingAsk>>>;
