//! Crate-wide error type.

use std::fmt;
use std::io;

use crate::ber::{DecodeError, Oid};

/// Why an SNMPv3 agent answered with a Report PDU instead of a Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportKind {
    /// `usmStatsUnsupportedSecLevels`: the user is not configured for this
    /// auth/priv combination.
    UnsupportedSecLevel,
    /// `usmStatsNotInTimeWindows`: engine boots/time out of sync (the client
    /// re-synchronises once automatically before reporting this).
    NotInTimeWindow,
    /// `usmStatsUnknownUserNames`.
    UnknownUserName,
    /// `usmStatsUnknownEngineIDs`.
    UnknownEngineId,
    /// `usmStatsWrongDigests`: wrong authentication password or protocol.
    WrongDigest,
    /// `usmStatsDecryptionErrors`: wrong privacy password or protocol.
    DecryptionError,
    /// Any other report, with the dotted OID of its first varbind (if any).
    Other(String),
}

impl ReportKind {
    pub(crate) fn from_report_oid(oid: Option<&Oid>) -> Self {
        const USM_STATS: [u32; 9] = [1, 3, 6, 1, 6, 3, 15, 1, 1];
        let Some(oid) = oid else {
            return Self::Other(String::new());
        };
        let arcs = oid.arcs();
        if arcs.len() >= 10 && arcs.starts_with(&USM_STATS) {
            match arcs.get(9) {
                Some(1) => return Self::UnsupportedSecLevel,
                Some(2) => return Self::NotInTimeWindow,
                Some(3) => return Self::UnknownUserName,
                Some(4) => return Self::UnknownEngineId,
                Some(5) => return Self::WrongDigest,
                Some(6) => return Self::DecryptionError,
                _ => {}
            }
        }
        Self::Other(oid.to_string())
    }
}

/// Errors returned by the SNMP client and MIB walkers.
#[derive(Debug)]
pub enum Error {
    /// Socket error.
    Io(io::Error),
    /// No matching response after all retries.
    Timeout,
    /// A message we built or a value we were asked to encode was invalid.
    Decode(DecodeError),
    /// The agent answered with a non-zero error-status.
    Snmp {
        /// RFC 3416 error-status code (see [`error_status_name`]).
        status: i32,
        /// 1-based index of the offending varbind (0 if not applicable).
        index: i32,
    },
    /// SNMPv3 agent answered with a Report PDU.
    Report(ReportKind),
    /// Invalid credentials or configuration (for example an SNMPv3 password
    /// shorter than 8 characters, or privacy without authentication).
    Config(&'static str),
    /// Cryptographic failure (malformed ciphertext, bad key length).
    Crypto(&'static str),
    /// A walk returned an OID that was not greater than the previous one;
    /// the agent is looping.
    NonIncreasing {
        /// Last OID accepted.
        previous: Oid,
        /// OID that failed to increase.
        next: Oid,
    },
    /// A walk exceeded the configured row cap.
    WalkLimit(usize),
}

/// Human-readable name for an RFC 3416 error-status value.
pub fn error_status_name(status: i32) -> &'static str {
    match status {
        0 => "noError",
        1 => "tooBig",
        2 => "noSuchName",
        3 => "badValue",
        4 => "readOnly",
        5 => "genErr",
        6 => "noAccess",
        7 => "wrongType",
        8 => "wrongLength",
        9 => "wrongEncoding",
        10 => "wrongValue",
        11 => "noCreation",
        12 => "inconsistentValue",
        13 => "resourceUnavailable",
        14 => "commitFailed",
        15 => "undoFailed",
        16 => "authorizationError",
        17 => "notWritable",
        18 => "inconsistentName",
        _ => "unknown",
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::Timeout => f.write_str("no response from agent"),
            Self::Decode(e) => write!(f, "encoding error: {e}"),
            Self::Snmp { status, index } => write!(
                f,
                "agent returned {} ({status}) at varbind {index}",
                error_status_name(*status)
            ),
            Self::Report(k) => write!(f, "agent sent SNMPv3 report: {k:?}"),
            Self::Config(m) => write!(f, "invalid configuration: {m}"),
            Self::Crypto(m) => write!(f, "crypto error: {m}"),
            Self::NonIncreasing { previous, next } => {
                write!(
                    f,
                    "agent returned non-increasing OID {next} after {previous}"
                )
            }
            Self::WalkLimit(n) => write!(f, "walk exceeded {n} rows"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Decode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;
