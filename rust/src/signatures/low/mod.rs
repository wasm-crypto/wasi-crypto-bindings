mod key_pair;
mod public_key;
mod state;
pub use key_pair::*;
pub use public_key::*;
pub use state::*;

use crate::common::*;
use crate::error::*;
use crate::raw;

pub type SignatureOptions = Options<algorithm_type::Signatures>;

#[derive(Debug)]
pub struct Signature {
    pub(crate) handle: raw::Signature,
    pub alg: &'static str,
}

impl Drop for Signature {
    fn drop(&mut self) {
        let _ = raw::signature_close(self.handle);
    }
}

impl Signature {
    fn decode_from(
        alg: &'static str,
        encoded: impl AsRef<[u8]>,
        encoding: raw::SignatureEncoding,
    ) -> Result<Self, Error> {
        let encoded = encoded.as_ref();
        let handle = raw::signature_import(
            alg.as_ptr(),
            alg.len(),
            encoded.as_ptr(),
            encoded.len(),
            encoding,
        )?;
        Ok(Signature { handle, alg })
    }

    pub fn from_raw(alg: &'static str, encoded: impl AsRef<[u8]>) -> Result<Self, Error> {
        Self::decode_from(alg, encoded, raw::SIGNATURE_ENCODING::RAW)
    }

    pub fn from_der(alg: &'static str, encoded: impl AsRef<[u8]>) -> Result<Self, Error> {
        Self::decode_from(alg, encoded, raw::SIGNATURE_ENCODING::DER)
    }

    fn encode_as(&self, encoding: raw::SignatureEncoding) -> Result<Vec<u8>, Error> {
        let array_handle = raw::signature_export(self.handle, encoding)?;
        ArrayOutput::new(array_handle).into_vec()
    }

    pub fn raw(&self) -> Result<Vec<u8>, Error> {
        self.encode_as(raw::SIGNATURE_ENCODING::RAW)
    }

    pub fn der(&self) -> Result<Vec<u8>, Error> {
        self.encode_as(raw::SIGNATURE_ENCODING::DER)
    }
}
