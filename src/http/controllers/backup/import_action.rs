use std::sync::Arc;

use my_http_server::macros::*;
use my_http_server::*;
use serde_json::json;

use crate::app::AppContext;
use crate::http::encryption::{encrypted, request_network_key};

#[http_route(
    method: "POST",
    route: "/api/import",
    summary: "Import an export",
    description: "Open the zip of /api/export with its password and put what it holds — the CAs, the certificates, the journal — in the place of what the service holds. What was in place is archived first, under the encryption key in force (archive), so a rollback with that key brings it back. The network key of this instance stays. The multipart body comes encrypted with the network key (aes128gcm); the answer {imported, archive, cas, certificates, journal_records} is encrypted with it",
    controller: "Backup",
    input_data: "ImportInputModel",
    result:[
        {status_code: 200, description: "Imported, encrypted"},
        {status_code: 403, description: "Not an export, the password does not open it, a CA in it is not valid, or a body under the encryption key"},
        {status_code: 415, description: "The body came in plain"},
    ]
)]
pub struct ImportAction {
    app: Arc<AppContext>,
}

impl ImportAction {
    pub fn new(app: Arc<AppContext>) -> Self {
        Self { app }
    }
}

async fn handle_request(
    action: &ImportAction,
    input_data: ImportInputModel,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let key = request_network_key(&action.app, ctx)?;
    let done =
        crate::flows::import_all(&action.app, input_data.file.into_vec(), input_data.password)
            .await?;
    let response = json!({
        "imported": true,
        "archive": done.archive,
        "cas": done.cas,
        "certificates": done.certificates,
        "journal_records": done.journal_records,
    });
    encrypted(HttpOutput::as_json(response), &key)
}

#[derive(MyHttpInput)]
pub struct ImportInputModel {
    #[http_form_data(name = "file", description = "The export: the zip /api/export gave")]
    pub file: RawData,

    #[http_form_data(name = "password", description = "The password the zip is locked with")]
    pub password: String,
}
