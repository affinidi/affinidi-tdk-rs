use serde::{Deserialize, Serialize};

pub mod compat;
pub mod delete;
pub mod fetch;
pub mod get;
pub(crate) mod kept;
pub mod known;
pub mod list;
pub mod pack;
pub mod problem_report;
pub(crate) mod sender_documents;
pub(crate) mod sender_refresh;
pub mod sending;
pub mod unpack;
pub mod wrapping;

// ── Re-exports of the storage-trait–facing message vocabulary ──────────
//
// The data types below live in `affinidi-messaging-mediator-common`'s
// `types::messages` module so the mediator's storage trait can describe
// its API without depending on the client SDK. They're re-exported here
// so existing call sites keep their `affinidi_messaging_sdk::messages::*`
// paths working unchanged.
pub use affinidi_messaging_mediator_types::messages::{
    FetchDeletePolicy, Folder, GenericDataStruct, GetMessagesResponse, MessageList,
    MessageListElement, MessageProtocol,
};

pub trait MessageDelete<T> {
    fn delete_message(response: &T) -> Result<&T, String>;
}
/// Generic response structure for all responses from the ATM API
#[derive(Serialize, Deserialize, Debug)]
#[allow(non_snake_case)]
pub struct SuccessResponse<T: GenericDataStruct> {
    pub sessionId: String,
    pub httpCode: u16,
    pub errorCode: i32,
    pub errorCodeStr: String,
    pub message: String,
    #[serde(bound(deserialize = ""))]
    pub data: Option<T>,
}

impl<T: GenericDataStruct> SuccessResponse<T> {
    /// Parse a body that [`check_response`](crate::errors::check_response)
    /// accepted. A success status whose body has another shape (a proxy's
    /// page, a different mediator version) is an error, not a panic.
    pub(crate) fn parse(context: &str, body: &str) -> Result<Self, crate::errors::ATMError> {
        serde_json::from_str(body).map_err(|e| {
            crate::errors::ATMError::TransportError(format!(
                "{context}: couldn't parse the response body: {e}"
            ))
        })
    }
}

/// Specific response structure for the authentication challenge response
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct AuthenticationChallenge {
    pub challenge: String,
    pub session_id: String,
}
impl GenericDataStruct for AuthenticationChallenge {}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct AuthorizationResponse {
    pub access_token: String,
    pub access_expires_at: u64,
    pub refresh_token: String,
    pub refresh_expires_at: u64,
}
impl GenericDataStruct for AuthorizationResponse {}

impl std::fmt::Debug for AuthorizationResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationResponse")
            .field("access_token", &"[REDACTED]")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_token", &"[REDACTED]")
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

/// Response from message_delete
/// - successful: Contains list of message_id's that were deleted successfully
/// - errors: Contains a list of message_id's and error messages for failed deletions
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DeleteMessageResponse {
    pub success: Vec<String>,
    pub errors: Vec<(String, String)>,
}
impl GenericDataStruct for DeleteMessageResponse {}
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct DeleteMessageRequest {
    pub message_ids: Vec<String>,
}
impl GenericDataStruct for DeleteMessageRequest {}

/// Get messages Request struct
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct GetMessagesRequest {
    pub message_ids: Vec<String>,
    pub delete: bool,
}
impl GenericDataStruct for GetMessagesRequest {}

#[derive(Serialize, Deserialize)]
pub struct EmptyResponse;
impl GenericDataStruct for EmptyResponse {}

#[cfg(test)]
mod folder_tests {
    use super::*;

    /// The route is `/list/{did_hash}/{folder}` and `Folder` is `rename_all =
    /// "lowercase"`, so the path segment the SDK builds from `Display` and the
    /// one axum deserialises must be the same string. They are produced by two
    /// different impls, so nothing but a test ties them together.
    #[test]
    fn a_folders_path_segment_round_trips() {
        for folder in [Folder::Inbox, Folder::Outbox] {
            let segment = folder.to_string();
            let parsed: Folder =
                serde_json::from_value(serde_json::Value::String(segment.clone())).unwrap();
            assert_eq!(parsed, folder, "`{segment}` did not parse back");
        }
        assert_eq!(Folder::Inbox.to_string(), "inbox");
        assert_eq!(Folder::Outbox.to_string(), "outbox");
    }

    /// A success status with a body that is not the expected JSON is an
    /// error the caller can handle, not a panic.
    #[test]
    fn a_success_body_of_another_shape_is_an_error() {
        for body in ["<html>gateway</html>", "", "{}", r#"{"data":[1,2,3]}"#] {
            let err = SuccessResponse::<GetMessagesResponse>::parse("fetch messages", body)
                .expect_err(body);
            assert!(
                matches!(&err, crate::errors::ATMError::TransportError(text)
                    if text.starts_with("fetch messages: couldn't parse")),
                "{err:?}"
            );
        }
        let ok = SuccessResponse::<String>::parse(
            "delete OOB invitation",
            r#"{"sessionId":"s","httpCode":200,"errorCode":0,"errorCodeStr":"NA","message":"ok","data":"done"}"#,
        )
        .unwrap();
        assert_eq!(ok.data.as_deref(), Some("done"));
    }
}
