//
// © 2026 PLOMID Technologies INDIA
// Licensed under the Apache License, Version 2.0.
//
// Bounded in-memory SSE event store implementing rmcp's EventStore contract
// so Streamable HTTP clients can reconnect with Last-Event-ID and replay
// missed events within a configured retention window.

use std::{
    collections::VecDeque,
    io,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use rmcp::transport::streamable_http_server::session::{
    EventStore, EventStoreError, EventStream, ServerSseMessage,
};
use tokio::sync::Mutex;

struct StoredEvent {
    stream_id: String,
    event: ServerSseMessage,
    stored_at: Instant,
}

pub struct BoundedEventStore {
    capacity: usize,
    ttl: Duration,
    events: Mutex<VecDeque<StoredEvent>>,
    next_id: AtomicU64,
}

impl std::fmt::Debug for BoundedEventStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BoundedEventStore")
            .field("capacity", &self.capacity)
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl BoundedEventStore {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl,
            events: Mutex::new(VecDeque::new()),
            next_id: AtomicU64::new(1),
        }
    }

    fn prune(events: &mut VecDeque<StoredEvent>, ttl: Duration, now: Instant) {
        while let Some(front) = events.front() {
            if now.duration_since(front.stored_at) >= ttl {
                events.pop_front();
            } else {
                break;
            }
        }
    }
}

#[async_trait::async_trait]
impl EventStore for BoundedEventStore {
    async fn store_event(
        &self,
        stream_id: &str,
        event: &ServerSseMessage,
    ) -> Result<String, EventStoreError> {
        let event_id = format!(
            "plomid-event-{}",
            self.next_id.fetch_add(1, Ordering::Relaxed)
        );
        let mut events = self.events.lock().await;
        let now = Instant::now();
        Self::prune(&mut events, self.ttl, now);
        while events.len() >= self.capacity {
            events.pop_front();
        }
        let mut stored = event.clone();
        stored.event_id = Some(event_id.clone());
        events.push_back(StoredEvent {
            stream_id: stream_id.to_owned(),
            event: stored,
            stored_at: now,
        });
        Ok(event_id)
    }

    async fn replay_events_after(
        &self,
        last_event_id: &str,
    ) -> Result<EventStream, EventStoreError> {
        let mut events = self.events.lock().await;
        Self::prune(&mut events, self.ttl, Instant::now());
        let last_index = events
            .iter()
            .position(|stored| stored.event.event_id.as_deref() == Some(last_event_id))
            .ok_or_else(|| io::Error::other("event not found or expired"))?;
        let stream_id = events[last_index].stream_id.clone();
        let replay = events
            .iter()
            .skip(last_index + 1)
            .filter(|stored| stored.stream_id == stream_id)
            .map(|stored| stored.event.clone())
            .collect::<Vec<_>>();
        Ok(Box::pin(futures::stream::iter(replay)))
    }
}

#[cfg(test)]
mod tests {
    use super::BoundedEventStore;
    use futures::StreamExt;
    use rmcp::transport::streamable_http_server::session::{EventStore, ServerSseMessage};
    use std::time::Duration;

    #[tokio::test]
    async fn replays_only_subsequent_events_for_the_same_stream() {
        let store = BoundedEventStore::new(8, Duration::from_secs(30));
        let first = store
            .store_event("stream-a", &ServerSseMessage::default())
            .await
            .expect("first");
        store
            .store_event("stream-b", &ServerSseMessage::default())
            .await
            .expect("other stream");
        let second = store
            .store_event("stream-a", &ServerSseMessage::default())
            .await
            .expect("second");
        let replay = store
            .replay_events_after(&first)
            .await
            .expect("replay")
            .map(|message| message.event_id.expect("event id"))
            .collect::<Vec<_>>()
            .await;
        assert_eq!(replay, vec![second]);
    }

    #[tokio::test]
    async fn capacity_bounds_events_and_unknown_ids_fail() {
        let store = BoundedEventStore::new(2, Duration::from_secs(30));
        let first = store
            .store_event("stream", &ServerSseMessage::default())
            .await
            .expect("first");
        for _ in 0..3 {
            store
                .store_event("stream", &ServerSseMessage::default())
                .await
                .expect("event");
        }
        assert!(store.replay_events_after(&first).await.is_err());
        assert!(store.replay_events_after("unknown").await.is_err());
    }
}
