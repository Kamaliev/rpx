use std::collections::VecDeque;
use std::io;
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::Duration;

type Job = Box<dyn FnOnce() + Send>;

/// Reuses blocking workers to avoid allocator growth from creating a thread for every connection.
pub(crate) struct Workers {
    stack_size: usize,
    state: Mutex<State>,
    ready: Condvar,
}

#[derive(Default)]
struct State {
    jobs: VecDeque<Job>,
    idle: usize,
}

const WORKER_IDLE: Duration = Duration::from_secs(30);

impl Workers {
    pub(crate) fn new(stack_size: usize) -> Self {
        Self {
            stack_size,
            state: Mutex::new(State::default()),
            ready: Condvar::new(),
        }
    }

    pub(crate) fn spawn(&'static self, f: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let job: Job = Box::new(f);
        let mut state = self.state.lock().unwrap();
        if state.idle > state.jobs.len() {
            state.jobs.push_back(job);
            self.ready.notify_one();
            return Ok(());
        }
        drop(state);
        thread::Builder::new()
            .stack_size(self.stack_size)
            .spawn(move || self.worker(job))?;
        Ok(())
    }

    fn worker(&'static self, first: Job) {
        let mut job = first;
        loop {
            job();
            let mut state = self.state.lock().unwrap();
            state.idle += 1;
            let (mut state, _) = self
                .ready
                .wait_timeout_while(state, WORKER_IDLE, |state| state.jobs.is_empty())
                .unwrap();
            state.idle -= 1;
            let Some(next) = state.jobs.pop_front() else {
                return;
            };
            job = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{OnceLock, mpsc};
    use std::time::Instant;

    #[test]
    fn sequential_connections_reuse_worker_threads() {
        static TEST_WORKERS: OnceLock<Workers> = OnceLock::new();
        let pool = TEST_WORKERS.get_or_init(|| Workers::new(64 * 1024));
        let (tx, rx) = mpsc::channel();
        let run_job = || {
            let tx = tx.clone();
            pool.spawn(move || tx.send(thread::current().id()).unwrap())
                .unwrap();
            let id = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while pool.state.lock().unwrap().idle == 0 {
                assert!(
                    Instant::now() < deadline,
                    "worker did not return to the idle pool"
                );
                thread::sleep(Duration::from_millis(1));
            }
            id
        };
        let first = run_job();
        for _ in 0..60 {
            assert_eq!(
                run_job(),
                first,
                "sequential jobs should reuse the same worker"
            );
        }
    }
}
