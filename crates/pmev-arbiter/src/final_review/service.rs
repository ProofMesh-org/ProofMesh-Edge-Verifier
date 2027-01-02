use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{sync_channel, Receiver, TrySendError};
use std::sync::PoisonError;

use super::{
    Arc, AtomicBool, Basis, FinalReviewer, Mutex, Ordering, Refusal, Review, ReviewJob,
    ReviewService,
};

pub(super) struct Submission {
    job: ReviewJob,
    rebuild: bool,
}

impl ReviewService {
    /// `done` is called once per finished job on a review thread.
    pub fn start(
        reviewer: Arc<FinalReviewer>,
        threads: usize,
        capacity: usize,
        done: impl Fn(ReviewJob, Review) + Send + Sync + 'static,
    ) -> std::io::Result<Self> {
        let (queue, jobs) = sync_channel(capacity);
        let mut service = Self {
            queue: Some(queue),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        };
        let jobs = Arc::new(Mutex::new(jobs));
        let done = Arc::new(done);
        for index in 0..threads.max(1) {
            let (reviewer, jobs, done) = (reviewer.clone(), jobs.clone(), done.clone());
            let stop = service.stop.clone();
            let thread = std::thread::Builder::new()
                .name(format!("final-review-{index}"))
                .spawn(move || work(&reviewer, &jobs, &stop, &*done))?;
            service.threads.push(thread);
        }
        Ok(service)
    }

    /// Never blocks. Gives the job back when the queue is full.
    pub fn submit(&self, job: ReviewJob) -> Result<(), Box<ReviewJob>> {
        self.enqueue(Submission {
            job,
            rebuild: false,
        })
    }

    /// For restricted compute, also compile and verify the original submission
    /// independently. A valid proof of the same statement alone is insufficient.
    pub fn submit_with_source_check(&self, job: ReviewJob) -> Result<(), Box<ReviewJob>> {
        self.enqueue(Submission { job, rebuild: true })
    }

    fn enqueue(&self, submission: Submission) -> Result<(), Box<ReviewJob>> {
        let Some(queue) = &self.queue else {
            return Err(Box::new(submission.job));
        };
        queue.try_send(submission).map_err(|err| match err {
            TrySendError::Full(item) | TrySendError::Disconnected(item) => Box::new(item.job),
        })
    }
}

impl Drop for ReviewService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.queue = None;
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

fn work(
    reviewer: &FinalReviewer,
    jobs: &Mutex<Receiver<Submission>>,
    stop: &AtomicBool,
    done: &(dyn Fn(ReviewJob, Review) + Send + Sync),
) {
    loop {
        let next = jobs.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(Submission { job, rebuild }) = next else {
            return;
        };
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // A panic must cost one job, not the thread. No state is shared between reviews
        // except the pools, which guard their own.
        let review = catch_unwind(AssertUnwindSafe(|| {
            reviewer.review_submission(&job, rebuild)
        }))
        .unwrap_or_else(|_| {
            // The proof may be what sets it off, so the next attempt needs another one.
            let refusal = Refusal::environment(Basis::Inconclusive, "the review panicked");
            Review::refused(&job, refusal)
        });
        let _ = catch_unwind(AssertUnwindSafe(|| done(job, review)));
    }
}
