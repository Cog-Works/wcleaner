//! Hands something from another thread to a task of the window. The task sleeps
//! until then, so an idle window doesn't have to wake up to look.
use std::{
    future::poll_fn,
    sync::Mutex,
    task::{Poll, Waker},
};

pub(crate) struct Mailbox<T>(Mutex<Slot<T>>);

struct Slot<T> {
    /// Only the newest value counts.
    value: Option<T>,
    waiting: Option<Waker>,
}

impl<T> Mailbox<T> {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(Slot {
            value: None,
            waiting: None,
        }))
    }

    pub(crate) fn post(&self, value: T) {
        let waiting = {
            let mut slot = self.0.lock().unwrap_or_else(|slot| slot.into_inner());
            slot.value = Some(value);
            slot.waiting.take()
        };
        if let Some(waiting) = waiting {
            waiting.wake();
        }
    }

    /// One task may wait at a time.
    pub(crate) async fn next(&self) -> T {
        poll_fn(|cx| {
            let mut slot = self.0.lock().unwrap_or_else(|slot| slot.into_inner());
            match slot.value.take() {
                Some(value) => Poll::Ready(value),
                None => {
                    slot.waiting = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Wake},
    };

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_post_wakes_the_waiting_task_once_and_the_newest_value_wins() {
        let mailbox = Arc::new(Mailbox::new());
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut next = pin!(mailbox.next());
        assert!(next.as_mut().poll(&mut cx).is_pending());
        assert_eq!(count.0.load(Ordering::Relaxed), 0);

        let sender = mailbox.clone();
        std::thread::spawn(move || {
            sender.post(1);
            sender.post(2);
        })
        .join()
        .unwrap();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert_eq!(next.as_mut().poll(&mut cx), Poll::Ready(2));
        assert!(pin!(mailbox.next()).poll(&mut cx).is_pending());
    }
}
