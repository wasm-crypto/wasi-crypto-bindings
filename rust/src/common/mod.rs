mod array_output;
mod options;
pub(crate) use array_output::*;
pub use options::Options;

pub mod algorithm_type {
    use crate::raw;

    pub trait AlgorithmType {
        const RAW: raw::AlgorithmType;
    }

    #[derive(Debug)]
    pub struct Symmetric;
    #[derive(Debug)]
    pub struct Signatures;
    #[derive(Debug)]
    pub struct KeyExchange;

    impl AlgorithmType for Symmetric {
        const RAW: raw::AlgorithmType = raw::ALGORITHM_TYPE::SYMMETRIC;
    }
    impl AlgorithmType for Signatures {
        const RAW: raw::AlgorithmType = raw::ALGORITHM_TYPE::SIGNATURES;
    }
    impl AlgorithmType for KeyExchange {
        const RAW: raw::AlgorithmType = raw::ALGORITHM_TYPE::KEY_EXCHANGE;
    }
}
