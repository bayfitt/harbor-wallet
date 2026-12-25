use std::{fmt, io};

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Json(serde_json::Error),
    InvalidData(&'static str),
    InvalidOwned(String),
    Rpc { code: i64 },
    Hex,
    Overflow,
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Json(error) => write!(f, "invalid JSON-RPC response: {error}"),
            Self::InvalidData(message) => write!(f, "invalid data: {message}"),
            Self::InvalidOwned(message) => write!(f, "invalid data: {message}"),
            Self::Rpc { code } => write!(f, "Electrum RPC error {code}"),
            Self::Hex => f.write_str("invalid hex"),
            Self::Overflow => f.write_str("integer overflow"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}
