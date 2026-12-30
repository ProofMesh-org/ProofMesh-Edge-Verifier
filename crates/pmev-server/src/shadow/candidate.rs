use super::comparison::{read_status, Reply};
use super::journal::{DueJob, Side, POLL_BATCH};
use super::relay::{ask, Endpoint};
use super::{Mirror, Submission};
use axum::http::StatusCode;
use futures_util::future::join_all;
use pmev_contract::pm_v1::MAX_RESPONSE_BYTES;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const MIRROR_RETRIES: [Duration; 2] = [Duration::from_millis(250), Duration::from_secs(1)];

impl Mirror {
    /// Repeat submissions one after another, in the order the Host was answered. A
    /// conflict between two requests with the same id would otherwise turn around.
    pub(super) async fn run_queue(self: Arc<Self>, mut queue: mpsc::Receiver<Submission>) {
        while let Some(submission) = queue.recv().await {
            let mut waits = MIRROR_RETRIES.iter();
            let candidate = loop {
                let answer = ask(
                    &self.http,
                    &self.lane.candidate,
                    &self.lane.candidate_token,
                    submission.endpoint,
                    submission.body.clone(),
                    MAX_RESPONSE_BYTES,
                )
                .await;
                let id = (!submission.request_id.is_empty()).then_some(&submission.request_id);
                let reply = answer.map(|answer| {
                    Reply::read(answer.status.as_u16(), &answer.body, id.map(String::as_str))
                });
                if reply.as_ref().is_some_and(|reply| reply.status < 500) {
                    break reply;
                }
                match waits.next() {
                    Some(wait) => tokio::time::sleep(*wait).await,
                    None => break reply,
                }
            };
            self.finish(
                submission.id,
                submission.endpoint,
                submission.request_id,
                submission.primary,
                candidate,
                None,
            )
            .await;
        }
    }

    /// Ask the new verifier for the verdicts of mirrored jobs.
    pub(super) async fn run_follower(self: Arc<Self>) {
        loop {
            let lost = self.lost.swap(0, Ordering::Relaxed);
            if lost > 0 && self.journal(move |j| j.add_lost(lost)).await.is_none() {
                self.lost.fetch_add(lost, Ordering::Relaxed);
            }
            let (lane, first) = (self.lane.name.clone(), self.first_poll_ms);
            let due = self.journal(move |j| j.due(&lane, first)).await;
            let due = due.unwrap_or_default();
            let more = due.len() >= POLL_BATCH as usize;
            join_all(due.into_iter().map(|job| self.poll(job))).await;
            if !more {
                let pause = self.first_poll_ms.clamp(10, 1_000);
                tokio::time::sleep(Duration::from_millis(pause)).await;
            }
        }
    }

    async fn poll(&self, job: DueJob) {
        let body = serde_json::json!({ "request_id": job.request_id }).to_string();
        let answer = ask(
            &self.http,
            &self.lane.candidate,
            &self.lane.candidate_token,
            Endpoint::Status,
            body.into(),
            MAX_RESPONSE_BYTES,
        )
        .await;
        let read = match answer {
            Some(answer) if answer.status == StatusCode::OK => read_status(
                &answer.body,
                &self.lane.candidate_keys,
                self.lane.worker_id.as_deref(),
                &job.sha256,
            ),
            // It accepted this job. The Host would take a 404 as permanent.
            Some(answer) if answer.status == StatusCode::NOT_FOUND => Err("lost_job"),
            // Asked again until the deadline.
            _ => Ok(None),
        };
        self.record(job.request_id, Side::Candidate, read).await;
    }
}
