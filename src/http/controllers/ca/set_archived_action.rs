use std::sync::Arc;

use my_http_server::macros::*;
use my_http_server::*;
use serde_json::json;

use crate::app::AppContext;
use crate::http::encryption::{encrypted, request_network_key};

#[http_route(
    method: "POST",
    route: "/api/ca/v1/set-archived",
    summary: "Mark a CA archived",
    description: "Mark the CA archived — it is there, but not in use — or take the mark off (archived: false). A mark for the UI only: the CA goes on issuing, revoking and being served to my-reverse-proxy as before. The body comes encrypted with the network key (aes128gcm); the answer {archived, changed} is encrypted with it. Journaled",
    controller: "Certificate Authority",
    input_data: "SetCaArchivedInputModel",
    result:[
        {status_code: 200, description: "Set, encrypted"},
        {status_code: 404, description: "No such CA"},
        {status_code: 415, description: "The body came in plain"},
    ]
)]
pub struct SetCaArchivedAction {
    app: Arc<AppContext>,
}

impl SetCaArchivedAction {
    pub fn new(app: Arc<AppContext>) -> Self {
        Self { app }
    }
}

async fn handle_request(
    action: &SetCaArchivedAction,
    input_data: SetCaArchivedInputModel,
    ctx: &HttpContext,
) -> Result<HttpOkResult, HttpFailResult> {
    let key = request_network_key(&action.app, ctx)?;
    let changed =
        crate::flows::set_ca_archived(&action.app, &input_data.ca_name, input_data.archived)
            .await?;
    let response = json!({ "archived": input_data.archived, "changed": changed });
    encrypted(HttpOutput::as_json(response), &key)
}

#[derive(MyHttpInput)]
pub struct SetCaArchivedInputModel {
    #[http_body(name = "caName", description = "CA Common Name")]
    pub ca_name: String,

    #[http_body(
        name = "archived",
        description = "true: there, but not in use; false: the mark taken off"
    )]
    pub archived: bool,
}
