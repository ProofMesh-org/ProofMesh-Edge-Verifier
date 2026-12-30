use std::io;
use std::ops::Range;

use super::{BaoError, Outboard, StreamVerifier, VerifiedGroup, GROUP};

impl<'a> StreamVerifier<'a> {
    pub fn new(outboard: &'a Outboard, range: Range<u64>) -> Result<Self, BaoError> {
        if outboard.align(range.clone())? != range {
            return Err(BaoError::BadRange);
        }
        Ok(Self {
            outboard,
            position: range.start,
            end: range.end,
            pending: Vec::new(),
            failed: false,
        })
    }

    /// 已验证并交给 `sink` 的末尾，断线后从这里续传。
    pub fn position(&self) -> u64 {
        self.position
    }

    pub fn push(
        &mut self,
        input: &[u8],
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> Result<(), BaoError> {
        if self.failed {
            return Err(BaoError::Poisoned);
        }
        let result = self.push_inner(input, sink);
        self.failed = result.is_err();
        result
    }

    fn push_inner(
        &mut self,
        mut input: &[u8],
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> Result<(), BaoError> {
        while !input.is_empty() {
            // 不超过 GROUP_LEN，转换不会截断。
            let want = (self.end - self.position).min(GROUP) as usize;
            if want == 0 {
                return Err(BaoError::TrailingData);
            }
            let take = (want - self.pending.len()).min(input.len());
            let (head, rest) = input.split_at(take);
            input = rest;
            let group = if self.pending.is_empty() && take == want {
                head
            } else {
                self.pending.extend_from_slice(head);
                if self.pending.len() < want {
                    return Ok(());
                }
                &self.pending
            };
            sink(self.outboard.verify_group(self.position, group)?).map_err(BaoError::Sink)?;
            self.position += want as u64;
            self.pending.clear();
        }
        Ok(())
    }

    pub fn finish(self) -> Result<(), BaoError> {
        if self.failed {
            return Err(BaoError::Poisoned);
        }
        if self.position != self.end {
            return Err(BaoError::Truncated {
                verified: self.position,
                expected: self.end,
            });
        }
        Ok(())
    }
}
