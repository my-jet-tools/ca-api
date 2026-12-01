use std::sync::Arc;

use my_http_server::macros::*;
use my_http_server::*;

use crate::app::AppContext;
use crate::http::encryption::{encrypted, request_network_key};

#[http_route(
    method: "POST",
    route: "/api/export",
    summary: "Export everything",
    description: "Everything but the keys — every CA with its private key, every certificate with its key, the serial counters, the journal — in one zip, every entry AES-256 under the password (WinZip AE-2: 7-Zip opens it). The network key is not in it. The body comes encrypted with the network key (aes128gcm); the answer, application/zip, is encrypted with it. Journaled",
    controller: "Backup",
    input_data: "ExportInputModel",
    result:[
        {status_code: 200, description: "The zip, encrypted"},
        {status_code: 403, description: "A password shorter than 16 characters, or a body under the encryption key"},
        {status_code: 415, description: "The body came in plain"},
    ]
)]
pub struct ExportAction {
    app: Arc<AppContext>,
}

impl ExportAction {
    pub fn new(app: Arc<AppContext>) -> Self {
        Self { app }
    }
}

async fn handle_request(
    action: &ExportAction,
    input_data: ExportInputModel,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let key = request_network_key(&action.app, ctx)?;
    let zip = crate::flows::export_all(&action.app, &input_data.password).await?;
    // No file name in a header: headers are not encrypted.
    let builder = HttpResultBuilder::new()
        .set_status_code(200)
        .set_content(zip)
        .set_content_type(WebContentType::Raw("application/zip".to_string()));
    encrypted(builder, &key)
}

#[derive(MyHttpInput)]
pub struct ExportInputModel {
    #[http_body(
        name = "password",
        description = "What the zip is locked with: at least 16 characters (openssl rand -base64 24)"
    )]
    pub password: String,
}
