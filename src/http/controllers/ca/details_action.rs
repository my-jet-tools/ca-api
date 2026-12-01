use std::sync::Arc;

use my_http_server::macros::*;
use my_http_server::*;

use crate::app::AppContext;
use crate::http::encryption::{encrypted, network_key};

#[http_route(
    method: "GET",
    route: "/api/ca/v1/details",
    summary: "Get the CAs with their marks",
    description: "Every CA for the UI: [{name, archived}], as JSON encrypted with the network key (aes128gcm). archived: there, but not in use — a mark that changes nothing else",
    controller: "Certificate Authority",
    result:[
        {status_code: 200, description: "The CAs, encrypted"},
    ]
)]
pub struct GetCaDetailsAction {
    app: Arc<AppContext>,
}

impl GetCaDetailsAction {
    pub fn new(app: Arc<AppContext>) -> Self {
        Self { app }
    }
}

async fn handle_request(
    action: &GetCaDetailsAction,
    _ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let key = network_key(&action.app)?;
    let details = crate::flows::list_ca_details(&action.app).await?;
    encrypted(HttpOutput::as_json(details), &key)
}
