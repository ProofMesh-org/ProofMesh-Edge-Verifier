//! 空闲时按心跳下发的列表预热基础包。

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::{lock, JobEngine, PrewarmOutcome, Runner, TICK};

impl<E: JobEngine> Runner<'_, E> {
    pub(super) fn interrupt_prewarm(&self) {
        if let Some(flag) = lock(&self.active_prewarm_cancel).as_ref() {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// 仅在完全空闲、未停机、未排空、未暂停升级、信任根有效且宿主机空闲时做后台预热。
    fn may_prewarm(&self) -> bool {
        self.online.load(Ordering::SeqCst)
            && self.check_admission().is_ok()
            && lock(&self.running).jobs == 0
            && self.host.hold(false).is_none()
    }

    /// 消费心跳下发的 `prewarm_packs`，在不占任务租约的前提下于空闲期预先下载基础包。
    pub(super) fn prewarm_loop(&self) {
        type PackListKey = (Option<u64>, Vec<(String, String)>);
        let mut backoff = self.backoff();
        let mut settled: HashSet<(Option<u64>, String, String)> = HashSet::new();
        let mut capacity_blocked_key: Option<PackListKey> = None;
        let idle_poll = self.settings.hold_poll.min(Duration::from_secs(1));
        while !self.stopping() {
            if !self.may_prewarm() {
                self.pause(idle_poll);
                continue;
            }
            let packs = lock(&self.prewarm_packs).clone();
            if packs.is_empty() {
                self.pause(idle_poll);
                continue;
            }
            let trust_ver = self.engine.trust_root_version();
            let list_sig: Vec<(String, String)> = packs
                .iter()
                .map(|p| (p.pack_id.clone(), p.bao_root.clone()))
                .collect();
            if capacity_blocked_key
                .as_ref()
                .is_some_and(|(v, sig)| *v == trust_ver && *sig == list_sig)
            {
                self.pause(self.settings.hold_poll);
                continue;
            }
            let done_count = packs
                .iter()
                .filter(|p| settled.contains(&(trust_ver, p.pack_id.clone(), p.bao_root.clone())))
                .count();
            self.prewarm_done.store(done_count, Ordering::Relaxed);
            self.prewarm_total.store(packs.len(), Ordering::Relaxed);
            let Some((index, pack)) = packs.iter().enumerate().find(|(_, p)| {
                !settled.contains(&(trust_ver, p.pack_id.clone(), p.bao_root.clone()))
            }) else {
                self.pause(self.settings.hold_poll);
                continue;
            };

            let cancel = Arc::new(AtomicBool::new(false));
            *lock(&self.active_prewarm_cancel) = Some(Arc::clone(&cancel));
            if !self.may_prewarm() {
                cancel.store(true, Ordering::SeqCst);
            }
            let finished = AtomicBool::new(false);
            let outcome = thread::scope(|scope| {
                let cancel_watch = Arc::clone(&cancel);
                let done_flag = &finished;
                scope.spawn(move || {
                    while !done_flag.load(Ordering::Acquire) {
                        if !self.may_prewarm() {
                            cancel_watch.store(true, Ordering::SeqCst);
                            return;
                        }
                        thread::sleep(TICK);
                    }
                });
                let result = self.engine.prewarm_pack(pack, &cancel);
                finished.store(true, Ordering::Release);
                result
            });
            *lock(&self.active_prewarm_cancel) = None;

            let key = (trust_ver, pack.pack_id.clone(), pack.bao_root.clone());
            match outcome {
                PrewarmOutcome::AlreadyCached => {
                    settled.insert(key);
                    self.prewarm_done.store(done_count + 1, Ordering::Relaxed);
                    backoff.reset();
                }
                PrewarmOutcome::Downloaded => {
                    settled.insert(key);
                    let now_done = done_count + 1;
                    self.prewarm_done.store(now_done, Ordering::Relaxed);
                    backoff.reset();
                    log!(
                        "prewarmed pack {} ({}/{})",
                        pack.pack_id,
                        now_done,
                        packs.len()
                    );
                }
                PrewarmOutcome::Skipped => {
                    settled.insert(key);
                    self.prewarm_done.store(done_count + 1, Ordering::Relaxed);
                }
                PrewarmOutcome::CapacityExceeded => {
                    log!(
                        "prewarm paused at pack {}: local cache capacity reached",
                        pack.pack_id
                    );
                    capacity_blocked_key = Some((trust_ver, list_sig));
                }
                PrewarmOutcome::Cancelled => {
                    // Interrupted by a claimed job, host activity, pause, drain, or shutdown.
                    // Leave unsettled without backoff so prewarming resumes once idle.
                }
                PrewarmOutcome::TransientError => {
                    let wait = backoff.next();
                    log!(
                        "prewarm pack {} ({}/{}) transient error; retrying in {}s",
                        pack.pack_id,
                        index + 1,
                        packs.len(),
                        wait.as_secs()
                    );
                    self.pause(wait);
                }
            }
        }
    }
}
