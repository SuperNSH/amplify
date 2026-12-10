//! Single-flight: the first caller runs the work, later callers await its outcome.
//! A leader that is dropped mid-flight (a cancelled future) or a `reset` releases
//! the waiters, who then run the work themselves instead of hanging.

use std::future::poll_fn;
use std::sync::Mutex;
use std::task::{Poll, Waker};

pub(crate) struct Flight<T> {
    state: Mutex<State<T>>,
}

struct State<T> {
    round: u64,
    leading: bool,
    outcome: Option<T>,
    waiters: Vec<Waker>,
}

pub(crate) enum Turn<'a, T> {
    Lead(Leader<'a, T>),
    /// The round to wait on.
    Follow(u64),
}

pub(crate) struct Leader<'a, T> {
    flight: &'a Flight<T>,
    round: u64,
}

impl<T: Clone> Flight<T> {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(State {
                round: 0,
                leading: false,
                outcome: None,
                waiters: Vec::new(),
            }),
        }
    }

    pub(crate) fn join(&self) -> Turn<'_, T> {
        let mut state = self.state.lock().expect("flight lock");
        if state.leading {
            return Turn::Follow(state.round);
        }
        state.round += 1;
        state.leading = true;
        state.outcome = None;
        Turn::Lead(Leader {
            flight: self,
            round: state.round,
        })
    }

    /// The outcome of `round`, or `None` when its leader went away without one.
    pub(crate) async fn wait(&self, round: u64) -> Option<T> {
        poll_fn(|cx| {
            let mut state = self.state.lock().expect("flight lock");
            if state.round != round {
                return Poll::Ready(None);
            }
            if !state.leading {
                return Poll::Ready(state.outcome.clone());
            }
            state.waiters.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Abandons the round in flight: its leader's outcome is dropped and its waiters retry.
    pub(crate) fn reset(&self) {
        let mut state = self.state.lock().expect("flight lock");
        if state.leading {
            state.round += 1;
            state.leading = false;
            state.outcome = None;
        }
        wake(&mut state.waiters);
    }

    fn end(&self, round: u64, outcome: Option<T>) {
        let mut state = self.state.lock().expect("flight lock");
        if state.round == round && state.leading {
            state.leading = false;
            state.outcome = outcome;
            wake(&mut state.waiters);
        }
    }
}

impl<T: Clone> Leader<'_, T> {
    pub(crate) fn land(self, outcome: T) {
        self.flight.end(self.round, Some(outcome));
        std::mem::forget(self);
    }
}

impl<T> Drop for Leader<'_, T> {
    fn drop(&mut self) {
        let mut state = self.flight.state.lock().expect("flight lock");
        if state.round == self.round && state.leading {
            state.leading = false;
            state.outcome = None;
            wake(&mut state.waiters);
        }
    }
}

fn wake(waiters: &mut Vec<Waker>) {
    for waker in waiters.drain(..) {
        waker.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn followers_share_the_leaders_outcome() {
        let flight = Flight::new();
        let Turn::Lead(leader) = flight.join() else {
            panic!("the first caller leads")
        };
        let Turn::Follow(round) = flight.join() else {
            panic!("the second caller follows")
        };
        let (waited, ()) = tokio::join!(flight.wait(round), async { leader.land(7) });
        assert_eq!(waited, Some(7));
        assert!(matches!(flight.join(), Turn::Lead(_)));
    }

    #[tokio::test]
    async fn a_dropped_leader_or_a_reset_releases_the_followers() {
        let flight: Flight<i32> = Flight::new();
        let Turn::Lead(leader) = flight.join() else {
            panic!()
        };
        let Turn::Follow(round) = flight.join() else {
            panic!()
        };
        let (waited, ()) = tokio::join!(flight.wait(round), async { drop(leader) });
        assert_eq!(waited, None);

        let Turn::Lead(stale) = flight.join() else {
            panic!()
        };
        let Turn::Follow(round) = flight.join() else {
            panic!()
        };
        flight.reset();
        assert_eq!(flight.wait(round).await, None);
        assert!(matches!(flight.join(), Turn::Lead(_)));
        stale.land(1);
    }
}
