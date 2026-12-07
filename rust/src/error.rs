use std::convert::TryFrom;

use num_enum::{IntoPrimitive, TryFromPrimitive};

use crate::raw;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Ord, PartialOrd, TryFromPrimitive, IntoPrimitive)]
#[repr(u16)]
pub enum Error {
    GuestError = raw::CRYPTO_ERRNO::GUEST_ERROR,
    NotImplemented = raw::CRYPTO_ERRNO::NOT_IMPLEMENTED,
    UnsupportedFeature = raw::CRYPTO_ERRNO::UNSUPPORTED_FEATURE,
    ProhibitedOperation = raw::CRYPTO_ERRNO::PROHIBITED_OPERATION,
    UnsupportedEncoding = raw::CRYPTO_ERRNO::UNSUPPORTED_ENCODING,
    UnsupportedAlgorithm = raw::CRYPTO_ERRNO::UNSUPPORTED_ALGORITHM,
    UnsupportedOption = raw::CRYPTO_ERRNO::UNSUPPORTED_OPTION,
    InvalidKey = raw::CRYPTO_ERRNO::INVALID_KEY,
    InvalidLength = raw::CRYPTO_ERRNO::INVALID_LENGTH,
    VerificationFailed = raw::CRYPTO_ERRNO::VERIFICATION_FAILED,
    RngError = raw::CRYPTO_ERRNO::RNG_ERROR,
    AlgorithmFailure = raw::CRYPTO_ERRNO::ALGORITHM_FAILURE,
    InvalidSignature = raw::CRYPTO_ERRNO::INVALID_SIGNATURE,
    Closed = raw::CRYPTO_ERRNO::CLOSED,
    InvalidHandle = raw::CRYPTO_ERRNO::INVALID_HANDLE,
    Overflow = raw::CRYPTO_ERRNO::OVERFLOW,
    InternalError = raw::CRYPTO_ERRNO::INTERNAL_ERROR,
    TooManyHandles = raw::CRYPTO_ERRNO::TOO_MANY_HANDLES,
    KeyNotSupported = raw::CRYPTO_ERRNO::KEY_NOT_SUPPORTED,
    KeyRequired = raw::CRYPTO_ERRNO::KEY_REQUIRED,
    InvalidTag = raw::CRYPTO_ERRNO::INVALID_TAG,
    InvalidOperation = raw::CRYPTO_ERRNO::INVALID_OPERATION,
    NonceRequired = raw::CRYPTO_ERRNO::NONCE_REQUIRED,
    InvalidNonce = raw::CRYPTO_ERRNO::INVALID_NONCE,
    OptionNotSet = raw::CRYPTO_ERRNO::OPTION_NOT_SET,
    NotFound = raw::CRYPTO_ERRNO::NOT_FOUND,
    ParametersMissing = raw::CRYPTO_ERRNO::PARAMETERS_MISSING,
    InProgress = raw::CRYPTO_ERRNO::IN_PROGRESS,
    IncompatibleKeys = raw::CRYPTO_ERRNO::INCOMPATIBLE_KEYS,
    Expired = raw::CRYPTO_ERRNO::EXPIRED,
}

impl From<raw::Error> for Error {
    fn from(raw::Error::WasiError(errno): raw::Error) -> Error {
        Error::from_raw_error(errno as u16).expect("CryptoErrno should not be success (0)")
    }
}

impl Error {
    pub fn from_raw_error(e: u16) -> Option<Self> {
        match e {
            0 => None,
            e => Some(Error::try_from(e).expect("Unexpected error")),
        }
    }
}
