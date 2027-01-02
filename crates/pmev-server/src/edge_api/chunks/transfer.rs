use super::{
    disk, Announced, Chunks, Progress, Sender, State, ANNOUNCED, MAX_MEMBER_UPLOADS, QUEUED,
};
use crate::edge_api::upload::{self, PartSpec, StoredPart, UploadError};
use crate::edge_api::vault::open_regular;
use crate::edge_api::EdgeError;
use pmev_contract::edge_v2::KproofReport;
use std::fs;
use std::io;
use std::path::Path;
use std::time::Instant;

impl Chunks {
    /// Start or continue the upload of a lease and return what is missing. Announcing
    /// another certificate starts over. The caller has checked the lease; `alive` tells
    /// whether another lease is still pending, independent of the wall clock.
    pub fn begin(
        &self,
        lease_id: &str,
        sender: Sender,
        kproof: &KproofReport,
        clock: impl Fn() -> Instant,
        alive: impl Fn(&str) -> bool,
    ) -> Result<Vec<u32>, EdgeError> {
        let wanted = Announced {
            sender,
            kproof: kproof.clone(),
        };
        let mut state = self.lock();
        let State {
            held,
            queued,
            progress,
        } = &mut *state;
        // Neither a repeat nor a replacement gets to restart an expired upload.
        self.ensure_live(progress.get(lease_id), clock())?;
        if held.get(lease_id) == Some(&wanted) {
            return Ok(self.missing(lease_id, kproof));
        }
        if queued.get(lease_id).is_some_and(|entry| entry != &wanted) {
            return Err(EdgeError::INVALID);
        }
        progress.retain(|id, _| id == lease_id || alive(id));
        self.drop_dead(held, |id| id == lease_id || alive(id));
        self.drop_dead(queued, |id| id == lease_id || alive(id));
        // Cleanup may have waited on the store. Check again before deleting
        // the old certificate or promoting a reservation.
        let now = clock();
        self.ensure_live(progress.get(lease_id), now)?;
        if held.contains_key(lease_id) {
            self.remove(held, lease_id).map_err(|error| {
                tracing::warn!(kind = ?error.kind(), "cannot remove an upload");
                EdgeError::busy(5)
            })?;
        }
        if held
            .values()
            .any(|a| a.sender.worker_id == wanted.sender.worker_id)
        {
            return Err(EdgeError::busy(30));
        }
        if queued.contains_key(lease_id) {
            // Promotion neither consumes a second reservation nor resets the
            // stall clock. A queued entry alone never authorizes a data write.
            let dir = self.dir.join(lease_id);
            fs::rename(dir.join(QUEUED), dir.join(ANNOUNCED)).map_err(disk)?;
            queued.remove(lease_id);
        } else {
            // Do not let another client using this worker jump the queue
            // between completion and promotion. The current upload can restart.
            if (!progress.contains_key(lease_id)
                && queued
                    .values()
                    .any(|a| a.sender.worker_id == wanted.sender.worker_id))
                || !self.fits(held, queued, &wanted)
            {
                return Err(EdgeError::busy(30));
            }
            self.persist(lease_id, &wanted, ANNOUNCED)?;
        }
        held.insert(lease_id.to_owned(), wanted);
        progress
            .entry(lease_id.to_owned())
            .or_insert(Progress { most: 0, at: now });
        Ok(self.missing(lease_id, kproof))
    }

    /// Reserve only the next certificate behind a live upload by the very
    /// same sender. Lack of room leaves the ordinary renewal unchanged.
    pub fn reserve_next(
        &self,
        lease_id: &str,
        sender: Sender,
        kproof: &KproofReport,
        clock: impl FnOnce() -> Instant,
        alive: impl Fn(&str) -> Result<bool, EdgeError>,
    ) -> Result<bool, EdgeError> {
        let wanted = Announced {
            sender,
            kproof: kproof.clone(),
        };
        let mut state = self.lock();
        let State {
            held,
            queued,
            progress,
        } = &mut *state;
        // An existing reservation can be retried after its predecessor leaves.
        if let Some(own) = progress.get(lease_id) {
            self.ensure_live(Some(own), clock())?;
            return Ok(queued.get(lease_id) == Some(&wanted));
        }
        if held.contains_key(lease_id)
            || queued.contains_key(lease_id)
            || queued
                .values()
                .any(|a| a.sender.worker_id == wanted.sender.worker_id)
            || !self.fits(held, queued, &wanted)
        {
            return Ok(false);
        }
        let Some((id, _)) = held.iter().find(|(_, a)| a.sender == wanted.sender) else {
            return Ok(false);
        };
        if !alive(id)? {
            return Ok(false);
        }
        // The requesting lease may have expired while we waited for the lock
        // or looked up its predecessor. Check it before reserving any space.
        if !alive(lease_id)? {
            return Err(EdgeError::STALE);
        }
        // Either lookup can consume the predecessor's remaining stall window.
        let now = clock();
        let Some(active) = progress.get(id) else {
            return Ok(false);
        };
        if self.ensure_live(Some(active), now).is_err() {
            return Ok(false);
        }
        self.persist(lease_id, &wanted, QUEUED)?;
        queued.insert(lease_id.to_owned(), wanted);
        progress.insert(lease_id.to_owned(), Progress { most: 0, at: now });
        Ok(true)
    }

    fn fits(
        &self,
        held: &std::collections::HashMap<String, Announced>,
        queued: &std::collections::HashMap<String, Announced>,
        wanted: &Announced,
    ) -> bool {
        let all = held.values().chain(queued.values());
        let reserved = all.clone().fold(0u64, |sum, a| {
            sum.saturating_add(a.kproof.encoded_size_bytes)
        });
        all.filter(|a| a.sender.member_id == wanted.sender.member_id)
            .count()
            < MAX_MEMBER_UPLOADS
            && reserved.saturating_add(wanted.kproof.encoded_size_bytes) <= self.budget
    }

    fn persist(&self, lease_id: &str, wanted: &Announced, name: &str) -> Result<(), EdgeError> {
        let directory = self.dir.join(lease_id);
        let text = serde_json::to_vec(wanted).map_err(|_| EdgeError::INTERNAL)?;
        let temp_announced = directory.join(".announced.tmp");
        let final_announced = directory.join(name);
        let persisted = fs::create_dir_all(&directory)
            .and_then(|()| fs::write(&temp_announced, text))
            .and_then(|()| fs::rename(&temp_announced, &final_announced));
        if let Err(error) = persisted {
            // Never leave a partially written announcement behind.
            let _ = fs::remove_dir_all(&directory);
            return Err(disk(error));
        }
        Ok(())
    }

    /// Keep a chunk whose size and digest were checked. A repeated one replaces the first.
    pub fn put(
        &self,
        lease_id: &str,
        kproof: &KproofReport,
        index: u32,
        part: StoredPart,
        clock: impl FnOnce() -> Instant,
    ) -> Result<Vec<u32>, EdgeError> {
        let mut state = self.lock();
        let now = clock();
        let State { held, progress, .. } = &mut *state;
        let Some(progress) = progress.get_mut(lease_id) else {
            return Err(EdgeError::busy(1));
        };
        self.ensure_live(Some(progress), now)?;
        // Replaced or given up while the chunk was on its way.
        if held.get(lease_id).map(|a| &a.kproof) != Some(kproof) {
            return Err(EdgeError::busy(1));
        }
        if let Err(failed) = part.file.persist(self.path(lease_id, index)) {
            // Excuse the same upload we just checked, without releasing its lock.
            progress.advance(now);
            return Err(disk(failed.error));
        }
        let missing = self.missing(lease_id, kproof);
        let received = kproof.chunk_count() as usize - missing.len();
        if received > progress.most {
            progress.most = received;
            progress.advance(now);
        }
        Ok(missing)
    }

    /// Join, unpack and check a complete upload. The chunks stay until [`Self::forget`],
    /// except when they do not add up to what was announced.
    pub fn assemble(
        &self,
        lease_id: &str,
        kproof: &KproofReport,
        staging: &Path,
    ) -> Result<StoredPart, EdgeError> {
        self.assemble_with_clock(lease_id, kproof, staging, Instant::now)
    }

    pub(super) fn assemble_with_clock(
        &self,
        lease_id: &str,
        kproof: &KproofReport,
        staging: &Path,
        clock: impl FnOnce() -> Instant,
    ) -> Result<StoredPart, EdgeError> {
        let files = {
            let state = self.lock();
            self.ensure_live(state.progress.get(lease_id), clock())?;
            if state.held.get(lease_id).map(|a| &a.kproof) != Some(kproof)
                || !self.missing(lease_id, kproof).is_empty()
            {
                return Err(EdgeError::INCOMPLETE);
            }
            (0..kproof.chunk_count())
                .map(|index| open_regular(&self.path(lease_id, index)))
                .collect::<io::Result<Vec<_>>>()
                .map_err(disk)?
        };
        upload::join(files, PartSpec::kproof(kproof), staging).map_err(|error| {
            if error == UploadError::Invalid {
                // A different certificate may have been announced during the join.
                let mut state = self.lock();
                if state.held.get(lease_id).map(|a| &a.kproof) == Some(kproof) {
                    self.drop_dead(&mut state.held, |id| id != lease_id);
                }
            }
            error.into()
        })
    }
}
