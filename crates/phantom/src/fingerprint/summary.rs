//! A compact profile inspection shared by the CLI and language bindings.

use phantom_profile::{
    ClientProfile, RequestField, RequestTemplate,
    catalog::{ProfileId, RequestTemplateKind},
};
use serde_json::{Map, Value, json};

use super::{Result, request_contexts};

/// Parses a named request context. Accepts the CLI, Python and JavaScript/Go
/// spellings, as well as the portable document's context key.
#[must_use]
pub fn parse_profile_context(context: &str) -> Option<RequestTemplateKind> {
    let canonical = match context {
        "navigation" => "Navigation",
        "fetch" => "Fetch",
        "fetch-no-store" | "fetch_no_store" | "fetchNoStore" => "FetchNoStore",
        "fetch-upload" | "fetch_upload" | "fetchUpload" => "FetchUpload",
        "script" => "Script",
        "stylesheet" => "Stylesheet",
        "image" => "Image",
        "font" => "Font",
        context => context,
    };
    request_contexts::KINDS
        .iter()
        .find_map(|&(token, kind)| (token == canonical).then_some(kind))
}

/// Lists the resolved catalog identifier (or custom base), named contexts,
/// supported protocols and required caller header names by context and protocol.
/// Configured HTTP/2 and HTTP/3 settings indicate their transport availability.
/// HTTP/1.1 also works with the client's standard settings when omitted.
///
/// # Errors
///
/// Returns an error if a catalog context association cannot be resolved.
pub fn inspect_profile(profile: &ClientProfile, resolved_id: Option<ProfileId>) -> Result<Value> {
    let mut contexts = Map::new();
    contexts.insert("raw".into(), coverage(profile, None));
    if let Some(template) = profile.request_template() {
        contexts.insert("profile".into(), coverage(profile, Some(template)));
    }
    for (kind, template) in request_contexts::entries(profile)? {
        let context = match kind {
            RequestTemplateKind::Navigation => "navigation",
            RequestTemplateKind::Fetch => "fetch",
            RequestTemplateKind::FetchNoStore => "fetch-no-store",
            RequestTemplateKind::FetchUpload => "fetch-upload",
            RequestTemplateKind::Script => "script",
            RequestTemplateKind::Stylesheet => "stylesheet",
            RequestTemplateKind::Image => "image",
            RequestTemplateKind::Font => "font",
            _ => continue,
        };
        contexts.insert(context.into(), coverage(profile, Some(&template)));
    }
    Ok(json!({
        "resolved_id": resolved_id.or_else(|| profile.request_context_profile()).map(ProfileId::as_str),
        "contexts": contexts,
    }))
}

fn coverage(profile: &ClientProfile, template: Option<&RequestTemplate>) -> Value {
    let mut protocols = Map::new();
    protocols.insert(
        "h1".into(),
        required(template.map(|item| item.http1_fields.as_slice())),
    );
    if profile.http2().is_some() {
        protocols.insert(
            "h2".into(),
            required(template.map(|item| item.http2_fields.as_slice())),
        );
    }
    let http3 = template.and_then(|item| item.http3_fields.as_deref());
    if profile.http3().is_some() && (template.is_none() || http3.is_some()) {
        protocols.insert("h3".into(), required(http3));
    }
    Value::Object(protocols)
}

fn required(fields: Option<&[RequestField]>) -> Value {
    Value::Array(
        fields
            .unwrap_or_default()
            .iter()
            .filter_map(|field| match field {
                RequestField::Caller {
                    name,
                    required: true,
                } => Some(json!(name)),
                _ => None,
            })
            .collect(),
    )
}
