use std::marker::PhantomData;

use super::algorithm_type::AlgorithmType;
use crate::error::Error;
use crate::raw;

#[derive(Debug)]
pub struct Options<T: AlgorithmType> {
    pub(crate) handle: raw::Options,
    _t: PhantomData<T>,
}

impl<T: AlgorithmType> Options<T> {
    pub fn new() -> Self {
        let handle = raw::options_open(T::RAW)
            .expect("options_open should not fail for valid algorithm types");
        Options {
            handle,
            _t: PhantomData,
        }
    }

    pub fn set(&mut self, name: &'static str, value: impl AsRef<[u8]>) -> Result<(), Error> {
        let value = value.as_ref();
        raw::options_set(
            self.handle,
            name.as_ptr(),
            name.len(),
            value.as_ptr(),
            value.len(),
        )
        .map_err(|e| e.into())
    }

    pub fn set_u64(&mut self, name: &'static str, value: u64) -> Result<(), Error> {
        raw::options_set_u64(self.handle, name.as_ptr(), name.len(), value).map_err(|e| e.into())
    }
}

impl<T: AlgorithmType> Default for Options<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: AlgorithmType> Drop for Options<T> {
    fn drop(&mut self) {
        let _ = raw::options_close(self.handle);
    }
}
