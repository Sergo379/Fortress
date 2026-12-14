use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use fortress_core::FileVersion;
use serde::Serialize;

use crate::{
    Stop,
    backup::filesystem::{mark, native},
};

use super::model::ContentSignal;

const VERIFIED_ZERO_FILL: &str = "CONTENT_VERIFIED_ZERO_FILL";
const MINIMUM_NONZERO_REFERENCE_BYTES: usize = 16;
pub(super) const BUDGET_LIMIT: &str = "CONTENT_BUDGET_OR_CANCELLED";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub code: &'static str,
    pub format: &'static str,
    pub bytes: usize,
    pub file_size: Option<u64>,
    pub entropy_milli: Option<u16>,
    pub entropy_change_milli: Option<i32>,
    pub size_changed: Option<bool>,
    pub feature_bp: Option<u16>,
}

impl Report {
    pub(super) fn missing(code: &'static str, relative: &Path) -> Self {
        Self {
            code,
            format: format(relative),
            bytes: 0,
            file_size: None,
            entropy_milli: None,
            entropy_change_milli: None,
            size_changed: None,
            feature_bp: None,
        }
    }

    pub(super) fn signal(&self) -> Option<ContentSignal> {
        self.feature_bp.map(|score| {
            if self.code == VERIFIED_ZERO_FILL {
                ContentSignal::VerifiedZeroFill
            } else {
                ContentSignal::Prefix(score)
            }
        })
    }
}

pub struct Sample<'a> {
    pub root: &'a Path,
    pub relative: &'a Path,
    pub limit: usize,
    pub until: Instant,
    pub stop: &'a Stop,
    pub previous: Option<&'a crate::backup::RiskReference>,
    pub expected: Option<(FileVersion, u64)>,
}

pub fn inspect(sample: Sample<'_>) -> Report {
    inspect_with(sample, || {})
}

pub(super) fn inspect_with(sample: Sample<'_>, after_read: impl FnOnce()) -> Report {
    let mut report = Report::missing("CONTENT_UNAVAILABLE", sample.relative);
    let result = (|| -> io::Result<()> {
        check(sample.stop, sample.until)?;
        let opened = native::read_source(sample.root, sample.relative);
        if opened.as_ref().is_err_and(native::source_busy) {
            report.code = "CONTENT_READ_BUSY";
            return Ok(());
        }
        let mut file = opened?;
        let before = mark(&file)?;
        report.file_size = Some(before.length);
        if let Some((version, length)) = sample.expected
            && (native::watch_version(&before.identity, before.changed) != Some(version)
                || before.length != length)
        {
            report.code = "CONTENT_OBSERVED_VERSION_UNAVAILABLE";
            return Ok(());
        }
        let mut prefix = zeroize::Zeroizing::new(vec![0; sample.limit.min(8192)]);
        let mut read = 0;
        while read < prefix.len() {
            check(sample.stop, sample.until)?;
            let n = file.read(&mut prefix[read..])?;
            if n == 0 {
                break;
            }
            read += n;
            report.bytes = read;
        }
        after_read();
        crate::backup::filesystem::restate(sample.root, sample.relative, &file, &before)?;
        check(sample.stop, sample.until)?;
        let reference = sample
            .previous
            .filter(|previous| previous.identity == before.identity);
        let mut determined = analyze(
            report.format,
            &prefix[..read],
            before.length <= read as u64,
            reference.map(|previous| previous.bytes.as_slice()),
        );
        if sample.previous.is_some() && reference.is_none() && determined.signal().is_none() {
            determined.code = "CONTENT_REFERENCE_OBJECT_CHANGED";
        }
        determined.file_size = report.file_size;
        report = determined;
        Ok(())
    })();
    if let Err(error) = result {
        report.code = match error.kind() {
            io::ErrorKind::Interrupted | io::ErrorKind::TimedOut => BUDGET_LIMIT,
            io::ErrorKind::WouldBlock => "CONTENT_CHANGED_DURING_READ",
            io::ErrorKind::PermissionDenied => "CONTENT_READ_DENIED",
            _ => "CONTENT_UNAVAILABLE",
        };
    }
    report
}

fn check(stop: &Stop, until: Instant) -> io::Result<()> {
    if Instant::now() >= until || stop.wait(Some(Duration::ZERO))? {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

pub fn format(path: &Path) -> &'static str {
    let Some(extension) = path.extension().and_then(|ext| ext.to_str()) else {
        return "unknown";
    };
    if extension.eq_ignore_ascii_case("png") {
        "png"
    } else if extension.eq_ignore_ascii_case("jpg") || extension.eq_ignore_ascii_case("jpeg") {
        "jpeg"
    } else if ["zip", "docx", "xlsx", "pptx", "odt"]
        .iter()
        .any(|value| extension.eq_ignore_ascii_case(value))
    {
        "zip"
    } else if extension.eq_ignore_ascii_case("pdf") {
        "pdf"
    } else if ["txt", "md", "csv"]
        .iter()
        .any(|value| extension.eq_ignore_ascii_case(value))
    {
        "text"
    } else {
        "unknown"
    }
}

pub fn analyze(
    format: &'static str,
    prefix: &[u8],
    complete: bool,
    previous: Option<&[u8]>,
) -> Report {
    let entropy = (!prefix.is_empty()).then(|| entropy(prefix));
    let delta = previous
        .filter(|value| !value.is_empty())
        .zip(entropy)
        .map(|(previous, current)| i32::from(current) - i32::from(self::entropy(previous)));
    let structure = structure(format, prefix, complete);
    let zero_fill = structure.is_none()
        && complete
        && previous.is_some_and(|reference| {
            reference.len() == prefix.len()
                && reference
                    .iter()
                    .filter(|&&byte| byte != 0)
                    .take(MINIMUM_NONZERO_REFERENCE_BYTES)
                    .count()
                    == MINIMUM_NONZERO_REFERENCE_BYTES
        })
        && prefix.iter().all(|&byte| byte == 0);
    let valid_before =
        previous.and_then(|value| self::structure(format, value, true)) == Some(true);
    let evidence = match structure {
        Some(false) if valid_before => Some(10_000),
        Some(false) => Some(8_000),
        Some(true) => Some(0),
        None => None,
    };
    Report {
        code: if zero_fill {
            VERIFIED_ZERO_FILL
        } else {
            match structure {
                Some(true) => "CONTENT_PREFIX_MATCH",
                Some(false) => "CONTENT_STRUCTURE_MISMATCH",
                None => "CONTENT_FORMAT_UNDETERMINED",
            }
        },
        format,
        bytes: prefix.len(),
        file_size: None,
        entropy_milli: entropy,
        entropy_change_milli: delta,
        size_changed: previous
            .filter(|_| complete)
            .map(|bytes| bytes.len() != prefix.len()),
        feature_bp: if zero_fill { Some(10_000) } else { evidence },
    }
}

fn structure(format: &str, bytes: &[u8], complete: bool) -> Option<bool> {
    match format {
        "png" => Some(
            bytes.len() >= 24
                && bytes.starts_with(b"\x89PNG\r\n\x1a\n")
                && bytes[8..16] == [0, 0, 0, 13, b'I', b'H', b'D', b'R']
                && bytes[16..20] != [0; 4]
                && bytes[20..24] != [0; 4],
        ),
        "jpeg" => Some(
            bytes.starts_with(&[0xff, 0xd8, 0xff]) && (!complete || bytes.ends_with(&[0xff, 0xd9])),
        ),
        "zip" => Some(
            (bytes.starts_with(b"PK\x03\x04") && bytes.len() >= 30)
                || (bytes.starts_with(b"PK\x05\x06") && bytes.len() >= 22),
        ),
        "pdf" => Some(bytes.starts_with(b"%PDF-") && bytes.get(5).is_some_and(u8::is_ascii_digit)),
        "text" => Some(
            !bytes.contains(&0)
                && match std::str::from_utf8(bytes) {
                    Ok(_) => true,
                    Err(error) => !complete && error.error_len().is_none(),
                },
        ),
        _ => None,
    }
}

fn entropy(bytes: &[u8]) -> u16 {
    let mut counts = [0_u32; 256];
    for byte in bytes {
        counts[usize::from(*byte)] += 1;
    }
    let bits = counts
        .into_iter()
        .filter(|n| *n != 0)
        .map(|n| {
            let p = f64::from(n) / bytes.len() as f64;
            -p * p.log2()
        })
        .sum::<f64>();
    (bits * 1000.0).round() as u16
}
