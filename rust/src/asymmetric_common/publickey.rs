use crate::common::*;
use crate::error::*;
use crate::raw;

#[derive(Debug)]
pub(crate) struct PublicKey {
    pub handle: raw::Publickey,
    pub alg: &'static str,
}

impl Drop for PublicKey {
    fn drop(&mut self) {
        let _ = raw::publickey_close(self.handle);
    }
}

impl PublicKey {
    fn decode_from(
        alg_type: raw::AlgorithmType,
        alg: &'static str,
        encoded: impl AsRef<[u8]>,
        encoding: raw::PublickeyEncoding,
    ) -> Result<Self, Error> {
        let encoded = encoded.as_ref();
        let handle = raw::publickey_import(
            alg_type,
            alg.as_ptr(),
            alg.len(),
            encoded.as_ptr(),
            encoded.len(),
            encoding,
        )?;
        Ok(PublicKey { handle, alg })
    }

    pub fn from_raw(
        alg_type: raw::AlgorithmType,
        alg: &'static str,
        encoded: impl AsRef<[u8]>,
    ) -> Result<Self, Error> {
        Self::decode_from(alg_type, alg, encoded, raw::PUBLICKEY_ENCODING::RAW)
    }

    pub fn from_pkcs8(
        alg_type: raw::AlgorithmType,
        alg: &'static str,
        encoded: impl AsRef<[u8]>,
    ) -> Result<Self, Error> {
        Self::decode_from(alg_type, alg, encoded, raw::PUBLICKEY_ENCODING::PKCS_8)
    }

    pub fn from_pem(
        alg_type: raw::AlgorithmType,
        alg: &'static str,
        encoded: impl AsRef<[u8]>,
    ) -> Result<Self, Error> {
        Self::decode_from(alg_type, alg, encoded, raw::PUBLICKEY_ENCODING::PEM)
    }

    pub fn from_sec(
        alg_type: raw::AlgorithmType,
        alg: &'static str,
        encoded: impl AsRef<[u8]>,
    ) -> Result<Self, Error> {
        Self::decode_from(alg_type, alg, encoded, raw::PUBLICKEY_ENCODING::SEC)
    }

    pub fn from_local(
        alg_type: raw::AlgorithmType,
        alg: &'static str,
        encoded: impl AsRef<[u8]>,
    ) -> Result<Self, Error> {
        Self::decode_from(alg_type, alg, encoded, raw::PUBLICKEY_ENCODING::LOCAL)
    }

    fn encode_as(&self, encoding: raw::PublickeyEncoding) -> Result<Vec<u8>, Error> {
        let array_handle = raw::publickey_export(self.handle, encoding)?;
        ArrayOutput::new(array_handle).into_vec()
    }

    pub fn raw(&self) -> Result<Vec<u8>, Error> {
        self.encode_as(raw::PUBLICKEY_ENCODING::RAW)
    }

    pub fn pkcs8(&self) -> Result<Vec<u8>, Error> {
        self.encode_as(raw::PUBLICKEY_ENCODING::PKCS_8)
    }

    pub fn pem(&self) -> Result<Vec<u8>, Error> {
        self.encode_as(raw::PUBLICKEY_ENCODING::PEM)
    }

    pub fn sec(&self) -> Result<Vec<u8>, Error> {
        self.encode_as(raw::PUBLICKEY_ENCODING::SEC)
    }

    pub fn local(&self) -> Result<Vec<u8>, Error> {
        self.encode_as(raw::PUBLICKEY_ENCODING::LOCAL)
    }
}
