//! Zstd 共享字典的训练与校验。

use blake3::Hash;

use super::{Dictionary, PackError, VerifiedManifest, DICTIONARY_LEN};

impl Dictionary {
    /// 发布端：用样本训练不超过 [`DICTIONARY_LEN`] 的字典。样本过少时 zstd 会报错。
    pub fn train<S: AsRef<[u8]>>(samples: &[S]) -> Result<Self, PackError> {
        let bytes = zstd::dict::from_samples(samples, DICTIONARY_LEN).map_err(PackError::Zstd)?;
        Ok(Self {
            hash: blake3::hash(&bytes),
            bytes,
        })
    }

    /// 接受下载到的字典，长度与哈希必须和签名清单一致。
    pub fn open(manifest: &VerifiedManifest, bytes: Vec<u8>) -> Result<Self, PackError> {
        let expected = manifest.dictionary.ok_or(PackError::WrongDictionary)?;
        let hash = blake3::hash(&bytes);
        if bytes.len() != expected.len as usize || hash != expected.hash {
            return Err(PackError::WrongDictionary);
        }
        Ok(Self { bytes, hash })
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
