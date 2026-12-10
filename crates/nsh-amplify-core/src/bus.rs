use std::sync::{Arc, Mutex};

use serde_json::Value as JsonValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerId(pub u64);

#[derive(Debug, Clone, PartialEq)]
pub struct HubEvent {
    pub channel: String,
    pub event: String,
    pub payload: JsonValue,
}

type Listener = Arc<dyn Fn(&HubEvent) + Send + Sync>;

#[derive(Default)]
pub struct EventBus(Mutex<Subscriptions>);

#[derive(Default)]
struct Subscriptions {
    listeners: Vec<(u64, String, Listener)>,
    next_id: u64,
}

impl EventBus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn listen(
        &self,
        channel: &str,
        listener: impl Fn(&HubEvent) + Send + Sync + 'static,
    ) -> ListenerId {
        let mut state = self.0.lock().expect("event bus lock");
        state.next_id += 1;
        let id = state.next_id;
        state
            .listeners
            .push((id, channel.to_owned(), Arc::new(listener)));
        ListenerId(id)
    }

    pub fn remove(&self, id: ListenerId) {
        let mut state = self.0.lock().expect("event bus lock");
        state.listeners.retain(|(known, _, _)| *known != id.0);
    }

    /// Listeners must not panic: a panic unwinds into the operation that sent the event.
    pub fn dispatch(&self, channel: &str, event: &str, payload: JsonValue) {
        // Listeners run outside the lock so one may listen, remove or dispatch.
        let snapshot: Vec<Listener> = {
            let state = self.0.lock().expect("event bus lock");
            state
                .listeners
                .iter()
                .filter(|(_, wanted, _)| wanted == channel)
                .map(|(_, _, listener)| Arc::clone(listener))
                .collect()
        };
        let event = HubEvent {
            channel: channel.to_owned(),
            event: event.to_owned(),
            payload,
        };
        for listener in snapshot {
            listener(&event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn dispatch_reaches_only_the_channel_in_subscription_order() {
        let (tx, rx) = mpsc::channel::<String>();
        let bus = EventBus::new();
        let first = tx.clone();
        bus.listen("auth", move |e| {
            first.send(format!("1:{}", e.event)).unwrap()
        });
        let other = tx.clone();
        bus.listen("storage", move |e| {
            other.send(format!("x:{}", e.event)).unwrap()
        });
        bus.listen("auth", move |e| tx.send(format!("2:{}", e.event)).unwrap());
        bus.dispatch("auth", "signedIn", JsonValue::Null);
        assert_eq!(rx.recv().unwrap(), "1:signedIn");
        assert_eq!(rx.recv().unwrap(), "2:signedIn");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn remove_stops_delivery_and_an_unknown_id_is_a_no_op() {
        let (tx, rx) = mpsc::channel::<JsonValue>();
        let bus = EventBus::new();
        let id = bus.listen("auth", move |e| tx.send(e.payload.clone()).unwrap());
        bus.remove(ListenerId(9_999));
        bus.dispatch("auth", "a", JsonValue::from(1));
        bus.remove(id);
        bus.dispatch("auth", "b", JsonValue::from(2));
        assert_eq!(rx.recv().unwrap(), JsonValue::from(1));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_listener_may_dispatch_without_deadlocking() {
        let (tx, rx) = mpsc::channel::<&'static str>();
        let bus = Arc::new(EventBus::new());
        let inner = Arc::clone(&bus);
        let outer_tx = tx.clone();
        bus.listen("a", move |_| {
            outer_tx.send("a").unwrap();
            inner.dispatch("b", "e", JsonValue::Null);
        });
        bus.listen("b", move |_| tx.send("b").unwrap());
        bus.dispatch("a", "e", JsonValue::Null);
        assert_eq!(rx.recv().unwrap(), "a");
        assert_eq!(rx.recv().unwrap(), "b");
    }
}
