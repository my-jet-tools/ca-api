//! Export and import: everything ca-api knows but its keys, in one zip under a password
//! ([`crate::storage::export`]). An import puts an export in the place of the CAs and the journal:
//! what was in place is archived first, under the encryption key in force, so a rollback with that
//! key brings it back. The network key of the instance stays as it is.

use std::collections::BTreeMap;

use crate::app::AppContext;
use crate::storage::export::{self, ExportContent};
use crate::storage::journal::{unix_now, JournalEvent, JournalRecord};
use crate::storage::{CaModel, StateModel};

use super::{blocking, validate_name, FlowError};

/// Everything — the CAs with their keys, the certificates with theirs, the journal — in a zip,
/// every entry AES-256 under `password`.
pub async fn export_all(app: &AppContext, password: &str) -> Result<Vec<u8>, FlowError> {
    export::check_password(password).map_err(FlowError::ValidationError)?;
    let content = {
        let opened = app.storage.lock().await?;
        let (records, unreadable) = opened
            .journal_records()
            .map_err(FlowError::SomethingWentWrong)?;
        if unreadable > 0 {
            crate::log::warn(format!(
                "{unreadable} journal line(s) do not open, and are not in the export"
            ));
        }
        ExportContent {
            cas: opened.state().cas.clone(),
            records,
        }
    };
    let (cas, certificates) = (content.cas.len(), content.certificates());
    let password = password.to_string();
    let zip = blocking(move || export::pack(&content, &password, unix_now())).await?;

    let opened = app.storage.lock().await?;
    let mut record = JournalRecord::new(JournalEvent::Exported, unix_now());
    record.cas = Some(cas);
    record.certificates = Some(certificates);
    opened.journal(record);
    crate::log::warn("Everything is exported: the CAs and their private keys, under a password");
    Ok(zip)
}

/// What an import did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDone {
    /// Where what was in place went, under the encryption key in force.
    pub archive: String,
    pub cas: usize,
    pub certificates: usize,
    pub journal_records: usize,
}

/// Put the export `zip`, opened with `password`, in the place of the CAs and the journal.
pub async fn import_all(
    app: &AppContext,
    zip: Vec<u8>,
    password: String,
) -> Result<ImportDone, FlowError> {
    if password.is_empty() {
        return Err(FlowError::ValidationError(
            "password: the password of the export is needed".to_string(),
        ));
    }
    // Opening it derives a key and inflates, checking every CA parses keys: off the async workers.
    let content = tokio::task::spawn_blocking(move || -> Result<ExportContent, FlowError> {
        let (_, mut content) = export::unpack(&zip, &password)
            .map_err(|e| FlowError::ValidationError(e.to_string()))?;
        content.cas = checked_cas(content.cas)?;
        Ok(content)
    })
    .await
    .map_err(|e| FlowError::SomethingWentWrong(e.to_string()))??;
    let (cas, certificates, journal_records) = (
        content.cas.len(),
        content.certificates(),
        content.records.len(),
    );

    let mut opened = app.storage.lock().await?;
    let state = StateModel {
        cas: content.cas,
        network_key: opened.state().network_key.clone(),
        journal_generation: None,
    };
    let imported = opened
        .import(state, &content.records)
        .map_err(FlowError::SomethingWentWrong)?;
    if let Some(e) = &imported.pending {
        crate::log::warn(format!(
            "The journal of the export is not in place yet; the next start puts it there: {e}"
        ));
    }
    let mut record = JournalRecord::of_archive(JournalEvent::Imported, &imported.archive);
    record.cas = Some(cas);
    record.certificates = Some(certificates);
    opened.journal(record);
    crate::log::info(
        "An export is imported: it took the place of the CAs; what was in place is archived",
    );
    Ok(ImportDone {
        archive: imported.archive,
        cas,
        certificates,
        journal_records,
    })
}

/// The CAs of an export, as they can be served: every name a valid one, every CA key the key of
/// its certificate, no serial twice within a CA, and the counter past every serial issued. The
/// errors name a CA by its place, never by its name: they go back in plain text.
fn checked_cas(cas: BTreeMap<String, CaModel>) -> Result<BTreeMap<String, CaModel>, FlowError> {
    let mut checked = BTreeMap::new();
    for (place, (name, mut ca)) in cas.into_iter().enumerate() {
        let which = format!("CA #{} of the export", place + 1);
        validate_name("its name", &name)
            .map_err(|_| FlowError::ValidationError(format!("{which}: its name is not valid")))?;
        let key_pair = rcgen::KeyPair::from_pem(&ca.private_key_pem)
            .map_err(|e| FlowError::ValidationError(format!("{which}: its key: {e}")))?;
        rcgen::Issuer::from_ca_cert_pem(&ca.cert_pem, key_pair).map_err(|e| {
            FlowError::ValidationError(format!("{which}: its certificate and key: {e}"))
        })?;
        let mut serials: Vec<u64> = ca.certificates.iter().map(|cert| cert.serial).collect();
        serials.sort_unstable();
        if serials.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(FlowError::ValidationError(format!(
                "{which}: two certificates have the same serial"
            )));
        }
        if let Some(highest) = serials.last() {
            ca.next_serial = ca.next_serial.max(highest + 1);
        }
        checked.insert(name, ca);
    }
    Ok(checked)
}
