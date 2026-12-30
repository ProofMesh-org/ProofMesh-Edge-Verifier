use std::io;

use super::{FetchError, FetchErrorKind};
use crate::bao_verify::BaoError;
use crate::inflight_gate::GateError;
use crate::local_store::StoreError;
use crate::packfile::{PackError, TrustRootLedgerError};

impl From<GateError> for FetchError {
    fn from(error: GateError) -> Self {
        match error {
            GateError::Cancelled => Self::Cancelled,
            GateError::Deadline => Self::DeltaBudgetExpired,
            GateError::Limit => PackError::LimitExceeded("unpack workspace").into(),
        }
    }
}

impl From<BaoError> for FetchError {
    fn from(error: BaoError) -> Self {
        // 落盘回调的错误经过 BaoError::Sink 传出，这里还原，避免磁盘故障被当成校验失败。
        match error {
            BaoError::Sink(error) => match error.downcast::<StoreError>() {
                Ok(error) => Self::Store(error),
                Err(error) => Self::Store(StoreError::Io(error)),
            },
            error => Self::Bao(error),
        }
    }
}

impl FetchError {
    /// 只有实际被拒绝的请求携带预签名时，调用方才应尝试更新授权。
    /// 403 也可能表示对象不存在，调用方须限制更新次数。
    pub fn is_presigned_access_denied(&self) -> bool {
        matches!(
            self,
            Self::Status {
                status: 401 | 403,
                presigned: true,
                ..
            }
        )
    }

    pub fn kind(&self) -> FetchErrorKind {
        use FetchErrorKind as Kind;
        match self {
            // 对象存储对无权列目录的请求用 403 表示不存在。
            Self::Status {
                status: 401 | 403 | 404 | 410,
                ..
            } => Kind::Missing,
            Self::Status { .. }
            | Self::Transport { .. }
            | Self::BadResponse { .. }
            | Self::TooManyRedirects
            | Self::DeltaBudgetExpired => Kind::Network,
            Self::BadUrl(_) => Kind::Refused,
            Self::Cancelled => Kind::Cancelled,
            Self::Pack(PackError::MissingModule(_)) | Self::Store(StoreError::MissingFile(_)) => {
                Kind::Missing
            }
            Self::TooLarge { .. } | Self::Bao(_) | Self::Pack(_) => Kind::Untrusted,
            Self::Ledger(TrustRootLedgerError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                ) =>
            {
                Kind::StorageFull
            }
            Self::Ledger(TrustRootLedgerError::Io(_) | TrustRootLedgerError::UnsafeLayout(_)) => {
                Kind::Storage
            }
            Self::Ledger(_) => Kind::Untrusted,
            Self::Store(StoreError::CapacityExceeded { .. }) => Kind::StorageFull,
            Self::Store(StoreError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                ) =>
            {
                Kind::StorageFull
            }
            Self::Store(_) => Kind::Storage,
        }
    }

    /// 哈希不符、签名不符和协议错误重试也不会变好，换源由调用方决定。
    pub(super) fn is_transient(&self) -> bool {
        match self {
            Self::Transport { .. } => true,
            Self::Status { status, .. } => matches!(status, 408 | 429 | 500..=599),
            _ => false,
        }
    }
}
