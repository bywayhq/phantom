//! Derive complete custom settings from a fixed catalog recipe.

use super::{FingerprintImportError, FingerprintImportErrorKind as Kind, Result, export, json};
use phantom_profile::{
    ClientProfile,
    catalog::{self, ProfileId, RequestTemplateKind},
};
use serde_json::{Map, Value};

/// Validated custom settings derived from one pinned catalog recipe.
///
/// The catalog identifier is provenance. The resolved profile has owned
/// request contexts and can be used independently of the catalog.
pub struct CustomProfile {
    base: ProfileId,
    base_template: Option<RequestTemplateKind>,
    overrides: Value,
    profile: ClientProfile,
    document: Vec<u8>,
}

impl std::fmt::Debug for CustomProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomProfile")
            .field("base", &self.base)
            .field("base_template", &self.base_template)
            .finish_non_exhaustive()
    }
}

impl CustomProfile {
    /// Resolves a JSON declaration with a fixed `base`, optional named
    /// `context`, and an `overrides` object. Without a context, no default
    /// request template is attached.
    ///
    /// # Errors
    ///
    /// Returns a bounded document or profile validation error.
    pub fn from_declaration(input: &[u8]) -> Result<Self> {
        let value = json::parse_declaration(input)?;
        value
            .record_with_optional(&["base", "overrides"], &["context"], "document")
            .map_err(precise_error)?;
        let base = value.member("base", "base")?.text("base")?;
        let template = value
            .optional_member("context", "document")?
            .filter(|value| !matches!(value, json::Value::Null))
            .map(|value| {
                super::parse_profile_context(value.text("context")?)
                    .ok_or_else(|| FingerprintImportError::new(Kind::InvalidValue, "context"))
            })
            .transpose()?;
        Self::resolve(base, template, value.member("overrides", "overrides")?)
    }

    /// Applies a sparse JSON object with the same field names as the `profile`
    /// object returned by [`describe_profile`](super::describe_profile).
    ///
    /// The base accepts a fixed selector or exact catalog identifier. Pass
    /// `Some(kind)` to select a default request template from that recipe.
    /// Omitted fields inherit, arrays replace whole lists in supplied order, and
    /// `null` clears optional settings and individual named request contexts.
    /// Switching a tagged object's `kind` or `variant` requires the complete
    /// object for the new tag.
    ///
    /// # Errors
    ///
    /// Returns the exact invalid override path where a specific field is
    /// identifiable. Cross-field validation may identify the containing layer.
    /// Also rejects unavailable bases or templates and oversized documents.
    ///
    /// ```
    /// use phantom::fingerprint::CustomProfile;
    ///
    /// let profile = CustomProfile::from_overrides(
    ///     "chrome-156-windows", None, br#"{"tls":{"close_notify":false}}"#,
    /// )?;
    /// let standalone = profile.export_json();
    /// assert!(!standalone.is_empty());
    /// # Ok::<(), phantom::fingerprint::FingerprintImportError>(())
    /// ```
    pub fn from_overrides(
        base: &str,
        template: Option<RequestTemplateKind>,
        overrides: &[u8],
    ) -> Result<Self> {
        Self::resolve(base, template, &json::parse_overrides(overrides)?)
    }

    /// Applies sparse JSON overrides using the browser recipe's default context.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown recipes, missing defaults or invalid overrides.
    pub fn from_browser_overrides(base: &str, overrides: &[u8]) -> Result<Self> {
        let definition = catalog::profile(base)
            .map_err(|error| FingerprintImportError::native("base", error))?;
        let original = definition
            .instantiate_browser()
            .map_err(|error| FingerprintImportError::native("base.request_template", error))?;
        Self::apply(
            definition.id(),
            definition.default_context(),
            original,
            &json::parse_overrides(overrides)?,
        )
    }

    fn resolve(
        base: &str,
        template: Option<RequestTemplateKind>,
        overrides: &json::Value,
    ) -> Result<Self> {
        let definition = catalog::profile(base)
            .map_err(|error| FingerprintImportError::native("base", error))?;
        let original = match template {
            Some(kind) => catalog::profile_for(definition.id().as_str(), kind),
            None => definition.instantiate(&[]),
        }
        .map_err(|error| FingerprintImportError::native("base.request_template", error))?;

        Self::apply(definition.id(), template, original, overrides)
    }

    fn apply(
        base: ProfileId,
        template: Option<RequestTemplateKind>,
        original: ClientProfile,
        overrides: &json::Value,
    ) -> Result<Self> {
        let json::Value::Object(overrides) = overrides else {
            return Err(FingerprintImportError::new(Kind::InvalidValue, "profile"));
        };
        let overrides = Value::Object(overrides.iter().map(json_member).collect());
        let (mut document, _) = export::describe(&original)?;
        merge(
            document
                .get_mut("profile")
                .ok_or_else(|| FingerprintImportError::new(Kind::MissingField, "profile"))?,
            &overrides,
            "",
        )?;
        let document = export::write_document(&document)?;
        let profile = super::import_profile_json(&document).map_err(precise_error)?;

        Ok(Self {
            base,
            base_template: template,
            overrides,
            profile,
            document,
        })
    }

    /// Returns the exact base identifier, including its catalog revision.
    #[must_use]
    pub const fn base(&self) -> ProfileId {
        self.base
    }

    /// Returns the base's selected default request context, if one was selected.
    #[must_use]
    pub const fn base_template(&self) -> Option<RequestTemplateKind> {
        self.base_template
    }

    /// Returns the declared overrides, including explicit nulls.
    #[must_use]
    pub const fn overrides(&self) -> &Value {
        &self.overrides
    }

    /// Borrows the complete resolved client settings.
    #[must_use]
    pub const fn profile(&self) -> &ClientProfile {
        &self.profile
    }

    /// Consumes the custom profile to return the complete client settings.
    #[must_use]
    pub fn into_profile(self) -> ClientProfile {
        self.profile
    }

    /// Returns the standalone version-2 document accepted by the full importer.
    #[must_use]
    pub fn export_json(&self) -> &[u8] {
        &self.document
    }
}

fn precise_error(mut error: FingerprintImportError) -> FingerprintImportError {
    if let Some(field) = error.precise_field.take() {
        error.field = field;
    }
    error
}

fn json_member((key, value): &(Box<str>, json::Value)) -> (String, Value) {
    (key.to_string(), into_json(value))
}

fn into_json(value: &json::Value) -> Value {
    match value {
        json::Value::Object(fields) => Value::Object(fields.iter().map(json_member).collect()),
        json::Value::Array(items) => Value::Array(items.iter().map(into_json).collect()),
        json::Value::Text(text) => Value::String(text.to_string()),
        json::Value::Number(value) => (*value).into(),
        json::Value::Bool(value) => (*value).into(),
        json::Value::Null => Value::Null,
    }
}

fn merge(base: &mut Value, overrides: &Value, path: &str) -> Result<()> {
    if let (Value::Object(base), Value::Object(overrides)) = (&mut *base, overrides)
        && !changed_tag(base, overrides)
    {
        for (key, value) in overrides {
            let field = json::member_path(path, key);
            if path == "request_contexts" {
                if !super::request_contexts::KINDS
                    .iter()
                    .any(|(name, _)| *name == key)
                {
                    return Err(json::unsupported(&field));
                }
                if value.is_null() {
                    base.remove(key);
                    continue;
                }
            } else if !base.contains_key(key) {
                return Err(json::unsupported(&field));
            }
            merge(base.entry(key).or_insert(Value::Null), value, &field)?;
        }
    } else {
        *base = overrides.clone();
    }
    Ok(())
}

fn changed_tag(base: &Map<String, Value>, overrides: &Map<String, Value>) -> bool {
    ["kind", "variant"].into_iter().any(|tag| {
        base.get(tag)
            .zip(overrides.get(tag))
            .is_some_and(|(old, new)| old != new)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::{describe_profile, import_profile_json};
    use serde_json::json;
    use std::error::Error;

    const BASE: &str = "chrome-156-windows";
    const NAVIGATION: Option<RequestTemplateKind> = Some(RequestTemplateKind::Navigation);

    #[test]
    fn browser_overrides_match_typed_edits_and_preserve_the_default()
    -> std::result::Result<(), Box<dyn Error>> {
        let selector = "chrome-154-windows";
        let mut expected = ClientProfile::browser(selector)?;
        expected.tls_mut().close_notify = false;
        expected.tls_mut().session_ticket_order = phantom_profile::SessionTicketOrder::OldestFirst;
        let custom = CustomProfile::from_browser_overrides(
            selector,
            br#"{"tls":{"close_notify":false,"session_ticket_order":"OldestFirst"}}"#,
        )?;
        assert_eq!(
            custom.base().as_str(),
            "chrome/154.0.8037.97/windows-11-26200/r1"
        );
        assert_eq!(custom.base_template(), NAVIGATION);
        assert_eq!(custom.overrides()["tls"]["close_notify"], false);
        assert_eq!(custom.profile(), &expected);
        assert_eq!(
            custom.export_json(),
            crate::fingerprint::export_profile_json(&expected)?
        );
        let raw = CustomProfile::from_browser_overrides(selector, br#"{"request_template":null}"#)?;
        assert!(raw.profile().request_template().is_none());
        let error =
            CustomProfile::from_browser_overrides(selector, br#"{"tls":{"close_notfy":true}}"#)
                .err()
                .ok_or("misspelled override accepted")?;
        assert_eq!(error.field(), "tls.close_notfy");
        Ok(())
    }

    #[test]
    fn declaration_reuses_native_validation_and_accepts_context_spellings()
    -> std::result::Result<(), Box<dyn Error>> {
        let expected = CustomProfile::from_overrides(
            "chrome-156-windows",
            Some(RequestTemplateKind::FetchNoStore),
            br#"{"tls":{"close_notify":false}}"#,
        )?;
        for name in [
            "FetchNoStore",
            "fetch-no-store",
            "fetch_no_store",
            "fetchNoStore",
        ] {
            let input = format!(
                r#"{{"base":"chrome-156-windows","context":"{name}","overrides":{{"tls":{{"close_notify":false}}}}}}"#
            );
            let actual = CustomProfile::from_declaration(input.as_bytes())?;
            assert_eq!(actual.base(), expected.base());
            assert_eq!(actual.export_json(), expected.export_json());
        }
        let Err(duplicate) =
            CustomProfile::from_declaration(br#"{"base":"ignored","base":"other","overrides":{}}"#)
        else {
            return Err("duplicate base must be rejected".into());
        };
        assert_eq!(duplicate.kind(), Kind::DuplicateField);
        assert_eq!(duplicate.field(), "base");
        Ok(())
    }

    #[test]
    fn sparse_wire_edits_match_full_imports_and_retain_request_contexts()
    -> std::result::Result<(), Box<dyn Error>> {
        let base = catalog::profile_for(BASE, RequestTemplateKind::Navigation)?;
        let baseline = describe_profile(&base)?;
        let mut ciphers = baseline["profile"]["tls"]["cipher_suites"].clone();
        ciphers
            .as_array_mut()
            .ok_or("missing TLS ciphers")?
            .swap(0, 1);
        let mut settings = baseline["profile"]["http2"]["initial_settings"].clone();
        settings
            .as_array_mut()
            .ok_or("missing HTTP/2 settings")?
            .reverse();
        assert!(baseline["profile"]["request_template"]["http2_priority"].is_object());
        for (layer, field, value) in [
            ("tls", "cipher_suites", ciphers),
            ("http2", "initial_settings", settings),
            ("request_template", "http2_priority", Value::Null),
        ] {
            let overrides = json!({layer: {field: value}});
            let custom =
                CustomProfile::from_overrides(BASE, NAVIGATION, &serde_json::to_vec(&overrides)?)?;
            let mut complete = baseline.clone();
            complete["profile"][layer][field] = value;
            let imported = import_profile_json(&serde_json::to_vec(&complete)?)?;
            assert_eq!(custom.profile(), &imported);
            assert_eq!(custom.base(), catalog::profile(BASE)?.id());
            assert_eq!(custom.base_template(), NAVIGATION);
            assert_eq!(custom.overrides(), &overrides);
            assert_eq!(describe_profile(custom.profile())?, complete);
            assert_eq!(import_profile_json(custom.export_json())?, imported);
            assert_eq!(
                custom.profile().request_contexts().collect::<Vec<_>>(),
                imported.request_contexts().collect::<Vec<_>>(),
            );
            assert!(custom.profile().request_contexts().count() > 1);
            assert!(custom.profile().request_context_profile().is_none());
        }
        Ok(())
    }

    #[test]
    fn request_field_lists_keep_the_supplied_order() -> std::result::Result<(), Box<dyn Error>> {
        let base = catalog::profile_for(BASE, RequestTemplateKind::Navigation)?;
        let mut complete = describe_profile(&base)?;
        let template = &mut complete["profile"]["request_template"];
        let mut changes = Map::new();
        for protocol in ["http1_fields", "http2_fields", "http3_fields"] {
            let fields = template[protocol]
                .as_array_mut()
                .ok_or("missing ordered fields")?;
            let position = |name| {
                fields
                    .iter()
                    .position(|field| {
                        field["name"]
                            .as_str()
                            .is_some_and(|actual| actual.eq_ignore_ascii_case(name))
                    })
                    .ok_or("missing field to reorder")
            };
            let language = position("accept-language")?;
            let encoding = position("accept-encoding")?;
            fields.swap(language, encoding);
            changes.insert(protocol.to_owned(), template[protocol].clone());
        }
        let overrides = serde_json::to_vec(&json!({"request_template": changes}))?;
        let custom = CustomProfile::from_overrides(BASE, NAVIGATION, &overrides)?;
        assert_eq!(describe_profile(custom.profile())?, complete);
        Ok(())
    }

    #[test]
    fn null_clears_only_the_selected_optional_settings() -> std::result::Result<(), Box<dyn Error>>
    {
        let custom = CustomProfile::from_overrides(
            BASE,
            NAVIGATION,
            br#"{"request_template":null,"request_contexts":{"Navigation":null},"http3":null}"#,
        )?;
        assert!(custom.profile().request_template().is_none());
        assert!(custom.profile().http3().is_none());
        let contexts = custom.profile().request_contexts().collect::<Vec<_>>();
        assert!(!contexts.is_empty());
        assert!(contexts.iter().all(|(kind, _)| Some(*kind) != NAVIGATION));
        Ok(())
    }

    #[test]
    fn invalid_overrides_identify_the_failing_path() -> std::result::Result<(), Box<dyn Error>> {
        for (overrides, path) in [
            (
                r#"{"tls":{"versions":{"wrong":true}}}"#,
                "tls.versions.wrong",
            ),
            (r#"{"tls":{"versions":null}}"#, "tls.versions"),
            (r#"{"unknown":null}"#, "unknown"),
            (
                r#"{"tls":{"record_size_limit":1}}"#,
                "tls.record_size_limit",
            ),
            (r#"{"tls":{"groups":[null]}}"#, "tls.groups[0]"),
            (
                r#"{"tls":{"alpn_protocols":[[256]]}}"#,
                "tls.alpn_protocols[0][0]",
            ),
            (
                r#"{"http2":{"initial_settings":[{"kind":"EnablePush","value":1}]}}"#,
                "http2.initial_settings[0].value",
            ),
            (
                r#"{"http2":{"initial_connection_window_size":-1}}"#,
                "http2.initial_connection_window_size",
            ),
            (
                r#"{"request_template":{"http2_fields":[{"variant":"Literal","name":"accept","extra":0}]}}"#,
                "request_template.http2_fields[0].extra",
            ),
            (
                r#"{"request_contexts":{"Unknown":null}}"#,
                "request_contexts.Unknown",
            ),
            (r#"{"tls":{"grease":false,"grease":true}}"#, "tls.grease"),
        ] {
            let error = CustomProfile::from_overrides(BASE, NAVIGATION, overrides.as_bytes())
                .err()
                .ok_or_else(|| format!("accepted invalid override {overrides}"))?;
            assert_eq!(error.field(), path, "{overrides}");
        }
        Ok(())
    }
}
