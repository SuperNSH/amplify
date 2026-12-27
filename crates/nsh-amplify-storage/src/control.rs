use std::{
    cell::{Cell, RefCell},
    future::Future,
    pin::pin,
    rc::Rc,
    task::{Poll, Waker},
};

use nsh_amplify_core::error::AmplifyError;

use crate::wire::{CANCELED, PAUSED};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Paused,
    Canceled,
}

#[derive(Debug, Default)]
struct State {
    stop: Cell<Option<Stop>>,
    waiting: RefCell<Vec<Waker>>,
}

#[derive(Debug, Clone, Default)]
pub struct CancelToken(Rc<State>);

impl PartialEq for CancelToken {
    fn eq(&self, other: &CancelToken) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CancelToken {}

impl CancelToken {
    pub fn new() -> CancelToken {
        CancelToken::default()
    }

    pub fn cancel(&self) {
        self.stop(Stop::Canceled);
    }

    pub fn pause(&self) {
        if self.0.stop.get().is_none() {
            self.stop(Stop::Paused);
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.stop.get() == Some(Stop::Canceled)
    }

    pub fn is_paused(&self) -> bool {
        self.0.stop.get() == Some(Stop::Paused)
    }

    fn stop(&self, stop: Stop) {
        self.0.stop.set(Some(stop));
        for waker in self.0.waiting.take() {
            waker.wake();
        }
    }

    fn error(&self, key: &str) -> Option<AmplifyError> {
        self.0.stop.get().map(|stop| match stop {
            Stop::Paused => AmplifyError::new(PAUSED, format!("the transfer of {key} was paused")),
            Stop::Canceled => {
                AmplifyError::new(CANCELED, format!("the transfer of {key} was canceled"))
            }
        })
    }

    fn register(&self, waker: &Waker) {
        let mut waiting = self.0.waiting.borrow_mut();
        if !waiting.iter().any(|known| known.will_wake(waker)) {
            waiting.push(waker.clone());
        }
    }
}

pub(crate) fn check(token: Option<&CancelToken>, key: &str) -> Result<(), AmplifyError> {
    token.and_then(|token| token.error(key)).map_or(Ok(()), Err)
}

pub(crate) async fn until_stopped<T>(
    token: Option<&CancelToken>,
    key: &str,
    future: impl Future<Output = Result<T, AmplifyError>>,
) -> Result<T, AmplifyError> {
    let Some(token) = token else {
        return future.await;
    };
    let mut future = pin!(future);
    std::future::poll_fn(|cx| {
        if let Some(error) = token.error(key) {
            return Poll::Ready(Err(error));
        }
        if let Poll::Ready(out) = future.as_mut().poll(cx) {
            return Poll::Ready(out);
        }
        token.register(cx.waker());
        match token.error(key) {
            Some(error) => Poll::Ready(Err(error)),
            None => Poll::Pending,
        }
    })
    .await
}
