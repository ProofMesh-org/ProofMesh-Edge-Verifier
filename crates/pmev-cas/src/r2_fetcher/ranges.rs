//! 合并下载区间，按 bao 组校验并续传。

use std::io;
use std::ops::Range;

use super::origin::{is_presigned, is_presigned_url};
use super::{FetchError, HttpFetcher};
use crate::bao_verify::{BaoError, Outboard, StreamVerifier, VerifiedGroup, VerifiedRange};
use crate::local_store::{Begin, LocalStore, Pinned};

/// 把需要的区间扩到 bao 组边界，再合并相邻或间隔很小的区间。
///
/// 每个输入区间必定完整落在某一个输出区间内。
pub fn plan_ranges(
    needed: &[Range<u64>],
    outboard: &Outboard,
    gap: u64,
    max_len: u64,
) -> Result<Vec<Range<u64>>, BaoError> {
    let mut aligned = needed
        .iter()
        .map(|range| outboard.align(range.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    aligned.sort_unstable_by_key(|range| (range.start, range.end));
    let mut plan: Vec<Range<u64>> = Vec::new();
    for next in aligned {
        if let Some(last) = plan.last_mut() {
            let end = last.end.max(next.end);
            let near = next.start <= last.end.saturating_add(gap);
            if next.end <= last.end || (near && end - last.start <= max_len) {
                last.end = end;
                continue;
            }
        }
        plan.push(next);
    }
    Ok(plan)
}

impl HttpFetcher {
    /// 把整个对象下载进 CAS。中断后（包括进程重启）从最后一个已校验的组继续。
    pub fn fetch_object(
        &self,
        url: &str,
        outboard: &Outboard,
        store: &LocalStore,
    ) -> Result<Pinned, FetchError> {
        self.check_object_len(outboard.object_len())?;
        if is_presigned_url(url) {
            store.mark_private_pack(&outboard.root())?;
        }
        let mut partial = match store.begin_partial(outboard)? {
            Begin::Cached(pinned) => return Ok(pinned),
            Begin::Partial(partial) => partial,
        };
        if partial.position() < outboard.object_len() {
            let range = partial.position()..outboard.object_len();
            self.stream(url, outboard, range, Some(store), &mut |group| {
                partial.append(&group).map_err(io::Error::other)
            })?;
        }
        Ok(partial.commit()?)
    }

    /// 下载若干区间，按 [`plan_ranges`] 合并请求，返回合并后的已校验区间。
    pub fn fetch_ranges(
        &self,
        url: &str,
        outboard: &Outboard,
        needed: &[Range<u64>],
    ) -> Result<Vec<VerifiedRange>, FetchError> {
        self.plan(outboard, needed)?
            .into_iter()
            .map(|range| self.fetch_aligned(url, outboard, range))
            .collect()
    }

    pub(super) fn plan(
        &self,
        outboard: &Outboard,
        needed: &[Range<u64>],
    ) -> Result<Vec<Range<u64>>, FetchError> {
        self.check_object_len(outboard.object_len())?;
        Ok(plan_ranges(
            needed,
            outboard,
            self.config.coalesce_gap,
            self.config.max_request_len,
        )?)
    }

    pub(super) fn fetch_aligned(
        &self,
        url: &str,
        outboard: &Outboard,
        range: Range<u64>,
    ) -> Result<VerifiedRange, FetchError> {
        let mut data = VerifiedRange::empty(outboard.root(), range.start);
        self.stream(url, outboard, range, None, &mut |group| {
            data.append(&group).map_err(io::Error::other)
        })?;
        Ok(data)
    }

    pub(super) fn check_object_len(&self, len: u64) -> Result<(), FetchError> {
        let limit = self.config.max_object_len;
        if len > limit {
            return Err(FetchError::TooLarge { limit });
        }
        Ok(())
    }

    /// 下载一段并逐组交给 `sink`，传输中断时从最后一个已校验的组继续。
    pub(super) fn stream(
        &self,
        url: &str,
        outboard: &Outboard,
        range: Range<u64>,
        store: Option<&LocalStore>,
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> Result<(), FetchError> {
        let url = self.parse_url(url)?;
        let mut position = range.start;
        let private = is_presigned(&url)
            || store.is_some_and(|store| store.is_private_pack(&outboard.root()));
        if let Some(source) = self.source.as_ref().filter(|_| !private) {
            // 进度只按实际交出的组计算，不依赖实现自报。
            let mut forward = |group: VerifiedGroup<'_>| {
                let next = position + group.data().len() as u64;
                let in_order = group.root() == outboard.root() && group.offset() == position;
                if !in_order || next > range.end {
                    return Err(io::Error::other("range source broke the group order"));
                }
                sink(group)?;
                position = next;
                Ok(())
            };
            source
                .stream(outboard, range.clone(), &self.cancel, &mut forward)
                .map_err(BaoError::Sink)?;
            if position == range.end {
                return Ok(());
            }
        }
        let mut stalled = 0;
        let mut failures = 0;
        loop {
            let mut verifier = StreamVerifier::new(outboard, position..range.end)?;
            let result = self.request_range(
                &url,
                position..range.end,
                outboard.object_len(),
                &mut |bytes| verifier.push(bytes, sink),
            );
            let reached = verifier.position();
            match result {
                Ok(()) => return Ok(verifier.finish()?),
                // 全部字节都已校验，连接收尾时的错误无关紧要。
                Err(error) if error.is_transient() && reached == range.end => return Ok(()),
                Err(error) => {
                    stalled = if reached > position { 1 } else { stalled + 1 };
                    failures += 1;
                    self.pause_or_fail(error, stalled, failures)?;
                }
            }
            position = reached;
        }
    }
}
