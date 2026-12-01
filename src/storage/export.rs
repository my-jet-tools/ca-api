//! The export: everything ca-api knows but its keys, in one zip under a password — to move the CAs
//! to another instance, or to keep a copy off the machine.
//!
//! Every entry is AES-256 (WinZip AE-2: 7-Zip and libarchive open it, the built-in zip tools of
//! macOS and Windows do not), compressed with deflate:
//!
//! - `manifest.json` — `{"format": "ca-api-export", "version": 1, "exported_at", "cas",
//!   "certificates", "journal_records"}`;
//! - `state.json` — `{"cas": {…}}`: every CA with its key, every certificate it issued with its
//!   key, the serial counters, as `state.enc` holds them — but not the network key;
//! - `journal.jsonl` — every record of the journal, oldest first, one JSON per line.
//!
//! The names of the entries are not encrypted — zip does not encrypt them — and tell nothing. The
//! key of an entry comes from the password through PBKDF2-HMAC-SHA1 with 1000 rounds, which is what
//! the format prescribes: little against a guessed password, so the password is what protects the
//! export, and it is at least [`MIN_PASSWORD_CHARS`] long.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use serde::{Deserialize, Serialize};
use zip::result::ZipError;
use zip::write::{FileOptions, SimpleFileOptions};
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use super::journal::JournalRecord;
use super::state_model::CaModel;

/// What `manifest.json` says an export is.
pub const EXPORT_FORMAT: &str = "ca-api-export";
/// The version of the export this build writes and reads.
pub const EXPORT_VERSION: u32 = 1;
/// The shortest password an export is made with.
pub const MIN_PASSWORD_CHARS: usize = 16;
/// The most an entry may hold once inflated: a zip bomb stops here.
const MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;

const MANIFEST_ENTRY: &str = "manifest.json";
const STATE_ENTRY: &str = "state.json";
const JOURNAL_ENTRY: &str = "journal.jsonl";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportManifest {
    pub format: String,
    pub version: u32,
    /// unix seconds
    pub exported_at: u64,
    pub cas: usize,
    pub certificates: usize,
    pub journal_records: usize,
}

/// What an export holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportContent {
    /// The CAs by their name, with their certificates.
    pub cas: BTreeMap<String, CaModel>,
    /// The journal, oldest first.
    pub records: Vec<JournalRecord>,
}

impl ExportContent {
    /// The certificate records of every CA.
    pub fn certificates(&self) -> usize {
        self.cas.values().map(|ca| ca.certificates.len()).sum()
    }
}

/// `state.json`.
#[derive(Serialize, Deserialize)]
struct ExportedState {
    cas: BTreeMap<String, CaModel>,
}

/// Why a zip is not taken as an export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnpackError {
    /// Not an export of ca-api: not a zip, an entry missing or not under a password, another
    /// format or version.
    NotAnExport(String),
    /// The password does not open it — or it was changed since.
    WrongPassword,
    /// An export, but what it holds cannot be read.
    Invalid(String),
}

impl std::fmt::Display for UnpackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnExport(e) => write!(f, "not an export of ca-api: {e}"),
            Self::WrongPassword => {
                write!(
                    f,
                    "the password does not open the export, or it was changed"
                )
            }
            Self::Invalid(e) => write!(f, "the export cannot be read: {e}"),
        }
    }
}

/// Whether `password` is good enough to make an export with: at least [`MIN_PASSWORD_CHARS`].
pub fn check_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "password: at least {MIN_PASSWORD_CHARS} characters — it alone protects the export (openssl rand -base64 24)"
        ));
    }
    Ok(())
}

/// `content` in a zip, every entry AES-256 under `password`.
pub fn pack(content: &ExportContent, password: &str, exported_at: u64) -> Result<Vec<u8>, String> {
    let manifest = ExportManifest {
        format: EXPORT_FORMAT.to_string(),
        version: EXPORT_VERSION,
        exported_at,
        cas: content.cas.len(),
        certificates: content.certificates(),
        journal_records: content.records.len(),
    };
    let state = ExportedState {
        cas: content.cas.clone(),
    };
    let mut journal = String::new();
    for record in &content.records {
        let line = serde_json::to_string(record)
            .map_err(|e| format!("a journal record cannot be exported: {e}"))?;
        journal.push_str(&line);
        journal.push('\n');
    }

    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .with_aes_encryption(AesMode::Aes256, password);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let manifest = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("the manifest cannot be exported: {e}"))?;
    write_entry(&mut zip, MANIFEST_ENTRY, options, &manifest)?;
    let state = serde_json::to_vec_pretty(&state)
        .map_err(|e| format!("the state cannot be exported: {e}"))?;
    write_entry(&mut zip, STATE_ENTRY, options, &state)?;
    write_entry(&mut zip, JOURNAL_ENTRY, options, journal.as_bytes())?;
    let zip = zip
        .finish()
        .map_err(|e| format!("the export cannot be written: {e}"))?;
    Ok(zip.into_inner())
}

fn write_entry(
    zip: &mut ZipWriter<Cursor<Vec<u8>>>,
    name: &str,
    options: FileOptions<'_, '_, ()>,
    content: &[u8],
) -> Result<(), String> {
    zip.start_file(name, options)
        .map_err(|e| format!("{name} cannot be written: {e}"))?;
    zip.write_all(content)
        .map_err(|e| format!("{name} cannot be written: {e}"))
}

/// What the export `zip` holds, opened with `password`.
pub fn unpack(zip: &[u8], password: &str) -> Result<(ExportManifest, ExportContent), UnpackError> {
    let mut archive = ZipArchive::new(Cursor::new(zip))
        .map_err(|e| UnpackError::NotAnExport(format!("not a zip ({e})")))?;
    let manifest: ExportManifest =
        serde_json::from_slice(&read_entry(&mut archive, MANIFEST_ENTRY, password)?)
            .map_err(|e| UnpackError::NotAnExport(format!("{MANIFEST_ENTRY}: {e}")))?;
    if manifest.format != EXPORT_FORMAT {
        return Err(UnpackError::NotAnExport(format!(
            "{MANIFEST_ENTRY} says it is {:?}",
            manifest.format
        )));
    }
    if manifest.version != EXPORT_VERSION {
        return Err(UnpackError::NotAnExport(format!(
            "version {} of the export: this build reads version {EXPORT_VERSION}",
            manifest.version
        )));
    }
    let state: ExportedState =
        serde_json::from_slice(&read_entry(&mut archive, STATE_ENTRY, password)?)
            .map_err(|e| UnpackError::Invalid(format!("{STATE_ENTRY}: {e}")))?;
    let journal = read_entry(&mut archive, JOURNAL_ENTRY, password)?;
    let journal = String::from_utf8(journal)
        .map_err(|e| UnpackError::Invalid(format!("{JOURNAL_ENTRY}: {e}")))?;
    let mut records = Vec::new();
    for (number, line) in journal.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record = serde_json::from_str(line).map_err(|e| {
            UnpackError::Invalid(format!("{JOURNAL_ENTRY}, line {}: {e}", number + 1))
        })?;
        records.push(record);
    }
    Ok((
        manifest,
        ExportContent {
            cas: state.cas,
            records,
        },
    ))
}

/// The entry `name`, decrypted with `password` — refused when it is not under a password — and
/// checked against the authentication code of the format.
fn read_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
    password: &str,
) -> Result<Vec<u8>, UnpackError> {
    let index = archive
        .index_for_name(name)
        .ok_or_else(|| UnpackError::NotAnExport(format!("there is no {name} in it")))?;
    let encrypted = archive
        .by_index_raw(index)
        .map_err(|e| UnpackError::NotAnExport(format!("{name}: {e}")))?
        .encrypted();
    if !encrypted {
        return Err(UnpackError::NotAnExport(format!(
            "{name} is not under a password"
        )));
    }
    let entry = archive
        .by_index_decrypt(index, password.as_bytes())
        .map_err(|e| match e {
            ZipError::InvalidPassword => UnpackError::WrongPassword,
            other => UnpackError::NotAnExport(format!("{name}: {other}")),
        })?;
    let mut content = Vec::new();
    entry
        .take(MAX_ENTRY_BYTES + 1)
        .read_to_end(&mut content)
        .map_err(|e| match e.kind() {
            // The authentication code does not match: another password, or a changed export.
            std::io::ErrorKind::InvalidData => UnpackError::WrongPassword,
            _ => UnpackError::Invalid(format!("{name}: {e}")),
        })?;
    if content.len() as u64 > MAX_ENTRY_BYTES {
        return Err(UnpackError::Invalid(format!(
            "{name} is larger than {MAX_ENTRY_BYTES} bytes"
        )));
    }
    Ok(content)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use super::{check_password, pack, unpack, ExportContent, UnpackError, EXPORT_VERSION};
    use crate::storage::journal::{JournalEvent, JournalRecord};
    use crate::storage::state_model::{CaModel, IssuedCertModel};

    const PASSWORD: &str = "correct horse battery staple";

    fn content() -> ExportContent {
        let mut ca = CaModel::new(
            "CA-CERTIFICATE-PEM".to_string(),
            "CA-PRIVATE-KEY-PEM".to_string(),
        );
        ca.next_serial = 2;
        ca.certificates.push(IssuedCertModel {
            cn: "alice@example.com".to_string(),
            serial: 1,
            issued_at: 1_763_200_800,
            revoked_at: None,
            cert_pem: Some("ALICE-CERTIFICATE-PEM".to_string()),
            private_key_pem: Some("ALICE-PRIVATE-KEY-PEM".to_string()),
        });
        let mut content = ExportContent::default();
        content.cas.insert("xfin-ca".to_string(), ca);
        let mut record = JournalRecord::new(JournalEvent::CertIssued, 1_763_200_800);
        record.ca = Some("xfin-ca".to_string());
        record.cn = Some("alice@example.com".to_string());
        record.serial = Some(1);
        content
            .records
            .push(JournalRecord::new(JournalEvent::Initialized, 1_763_200_000));
        content.records.push(record);
        content
    }

    #[test]
    fn what_is_packed_unpacks_with_the_password_only() {
        let zip = pack(&content(), PASSWORD, 1_763_300_000).unwrap();
        let text = String::from_utf8_lossy(&zip);
        for secret in ["PRIVATE-KEY", "CERTIFICATE", "xfin-ca", "alice"] {
            assert!(!text.contains(secret), "the zip shows {secret}");
        }

        let (manifest, unpacked) = unpack(&zip, PASSWORD).unwrap();
        assert_eq!(unpacked, content());
        assert_eq!(manifest.version, EXPORT_VERSION);
        assert_eq!(
            (
                manifest.cas,
                manifest.certificates,
                manifest.journal_records,
                manifest.exported_at
            ),
            (1, 1, 2, 1_763_300_000)
        );
        assert_eq!(
            unpack(&zip, "another password, long enough").unwrap_err(),
            UnpackError::WrongPassword
        );
    }

    #[test]
    fn what_is_not_an_export_is_refused() {
        assert!(matches!(
            unpack(b"not a zip", PASSWORD),
            Err(UnpackError::NotAnExport(_))
        ));
        // A zip with no password on it.
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"{}").unwrap();
        let plain = zip.finish().unwrap().into_inner();
        let refused = unpack(&plain, PASSWORD).unwrap_err();
        assert!(
            matches!(&refused, UnpackError::NotAnExport(e) if e.contains("not under a password")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_password_is_at_least_16_characters() {
        assert!(check_password("short").is_err());
        assert!(check_password("fifteen chars!!").is_err());
        assert!(check_password("sixteen chars!!!").is_ok());
    }
}
