//! Caller-owned immutable profiles, independent of HTTP admission and handles.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

use phantom::fingerprint::{self, FingerprintImportErrorKind};
use phantom_profile::{
    ClientProfile,
    catalog::{self, ProfileDefinition, ProfileId, RequestTemplateKind},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{error::Failure, operations};

pub(super) const MAX_DOCUMENT: usize = 16 * 1024 * 1024;

pub(super) struct ProfileState {
    settings: ClientProfile,
    definition: Option<&'static ProfileDefinition>,
    base: Option<ProfileId>,
}

impl ProfileState {
    fn catalog(identifier: &str, context: Option<&str>) -> Result<Self, Failure> {
        let definition =
            catalog::profile(identifier).map_err(|_| Failure::new("unknown_profile"))?;
        let mut settings = definition
            .instantiate(&[])
            .map_err(|_| Failure::new("invalid_profile"))?;
        if let Some(context) = context {
            settings = settings.with_request_template(catalog_template(definition, context)?);
        }
        Ok(Self {
            settings,
            definition: Some(definition),
            base: None,
        })
    }

    pub(super) fn selected(&self, context: Option<&str>) -> Result<ClientProfile, Failure> {
        let raw = self.settings.clone().without_request_template();
        match context.unwrap_or("raw") {
            "" | "raw" => Ok(raw),
            "profile" => self
                .settings
                .request_template()
                .cloned()
                .map(|template| raw.with_request_template(template))
                .ok_or_else(|| Failure::new("context_unavailable")),
            context => {
                let kind = template_kind(context)?;
                let template = if let Some(definition) = self.definition {
                    definition.request_template(kind).ok()
                } else if self.base.is_some() {
                    self.settings
                        .request_contexts()
                        .find(|(context, _)| *context == kind)
                        .map(|(_, template)| template.as_ref().clone())
                } else {
                    None
                }
                .ok_or_else(|| Failure::new("context_unavailable"))?;
                Ok(raw.with_request_template(template))
            }
        }
    }
}

fn catalog_template(
    definition: &ProfileDefinition,
    context: &str,
) -> Result<phantom_profile::RequestTemplate, Failure> {
    definition
        .request_template(template_kind(context)?)
        .map_err(|_| Failure::new("context_unavailable"))
}

fn template_kind(context: &str) -> Result<RequestTemplateKind, Failure> {
    fingerprint::parse_profile_context(context).ok_or_else(|| Failure::new("invalid_context"))
}

#[derive(Default)]
struct Registry {
    last: u64,
    owners: HashMap<u64, Arc<ProfileState>>,
}

impl Registry {
    fn insert(
        &mut self,
        owner: ProfileState,
        fields: Option<(Vec<String>, Vec<String>)>,
    ) -> Result<Vec<u8>, Failure> {
        let id = self
            .last
            .checked_add(1)
            .ok_or_else(|| Failure::new("profile_id_exhausted"))?;
        let mut value = json!({"id": id, "catalog_id": owner.definition.map(|definition| definition.id().as_str())});
        if let Some((observed, supplemented)) = fields {
            value["observed_fields"] = json!(observed);
            value["supplemented_fields"] = json!(supplemented);
        }
        // Serialize before publishing ownership: an ABI failure must not strand it.
        let reply = success(value)?;
        self.owners
            .try_reserve(1)
            .map_err(|_| Failure::new("profile_allocation"))?;
        self.owners.insert(id, Arc::new(owner));
        self.last = id;
        Ok(reply)
    }
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

pub(super) fn get(id: u64) -> Result<Arc<ProfileState>, Failure> {
    registry()
        .lock()
        .map_err(|_| Failure::new("internal"))?
        .owners
        .get(&id)
        .cloned()
        .ok_or_else(|| Failure::new("profile_closed"))
}

pub(super) fn named(identifier: &str, context: Option<&str>) -> Result<ClientProfile, Failure> {
    ProfileState::catalog(identifier, None)?.selected(context)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Catalog {
        identifier: String,
        context: Option<String>,
    },
    Browser {
        selector: String,
    },
    CatalogIds {},
    Inspect {
        profile: u64,
    },
    Custom {},
    Derived {
        selector: String,
    },
    Import {},
    ImportJa3 {
        base: u64,
    },
    ImportClientHello {
        base: u64,
    },
    ImportAkamai {
        base: u64,
    },
    ImportJa4 {
        base: u64,
        format: String,
    },
    ImportQuicTransport {
        base: u64,
    },
    Export {
        profile: u64,
    },
    Release {
        profile: u64,
    },
}

fn success(value: Value) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(&json!({"value": value}))
        .map_err(|_| Failure::new("internal"))
        .and_then(|bytes| {
            if bytes.len() <= operations::MAX_METADATA {
                Ok(bytes)
            } else {
                Err(Failure::new("metadata_limit"))
            }
        })
}

fn document_error(operation: &str, kind: FingerprintImportErrorKind, field: &str) -> Vec<u8> {
    let kind = match kind {
        FingerprintImportErrorKind::MalformedJson => "malformed_json",
        FingerprintImportErrorKind::MalformedDescription => "malformed_description",
        FingerprintImportErrorKind::TooLarge => "too_large",
        FingerprintImportErrorKind::MissingField => "missing_field",
        FingerprintImportErrorKind::DuplicateField => "duplicate_field",
        FingerprintImportErrorKind::UnsupportedFormat => "unsupported_format",
        FingerprintImportErrorKind::LossyDescription => "lossy_description",
        FingerprintImportErrorKind::UnsupportedSetting => "unsupported_setting",
        FingerprintImportErrorKind::InvalidValue => "invalid_value",
        FingerprintImportErrorKind::InvalidSettings => "invalid_settings",
        _ => "unknown",
    };
    serde_json::to_vec(
        &json!({"error": {"kind": format!("profile_{operation}_{kind}"), "field": field}}),
    )
    .unwrap_or_else(|_| operations::failure(Failure::new("internal")))
}

fn store_custom(
    result: Result<fingerprint::CustomProfile, fingerprint::FingerprintImportError>,
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let custom = match result {
        Ok(custom) => custom,
        Err(error) => {
            return Ok((
                document_error("import", error.kind(), error.field()),
                Vec::new(),
            ));
        }
    };
    let owner = ProfileState {
        base: Some(custom.base()),
        settings: custom.into_profile(),
        definition: None,
    };
    Ok((
        registry()
            .lock()
            .map_err(|_| Failure::new("internal"))?
            .insert(owner, None)?,
        Vec::new(),
    ))
}

enum Observation {
    Ja3,
    ClientHello,
    Akamai,
    Ja4(String),
    QuicTransport,
}

fn import_observation(
    base: u64,
    input: &[u8],
    observation: Observation,
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    // Retain an immutable owner before parsing. A concurrent Close either wins
    // this lookup or leaves these settings available through the entire import.
    let base = get(base)?;
    let text = match &observation {
        Observation::Ja3 | Observation::Akamai | Observation::Ja4(_) => {
            match std::str::from_utf8(input) {
                Ok(text) => text,
                Err(_) => {
                    let field = match &observation {
                        Observation::Ja3 => "ja3",
                        Observation::Akamai => "akamai",
                        _ => "ja4",
                    };
                    return Ok((
                        document_error("import", FingerprintImportErrorKind::InvalidValue, field),
                        Vec::new(),
                    ));
                }
            }
        }
        _ => "",
    };
    let imported = match observation {
        Observation::Ja3 => fingerprint::import_ja3_profile(text, &base.settings),
        Observation::ClientHello => fingerprint::import_client_hello_profile(input, &base.settings),
        Observation::Akamai => fingerprint::import_akamai_profile(text, &base.settings),
        Observation::Ja4(format) => {
            let format = match format.as_str() {
                "sorted" => fingerprint::Ja4RawFormat::Sorted,
                "original" => fingerprint::Ja4RawFormat::Original,
                _ => {
                    return Ok((
                        document_error(
                            "import",
                            FingerprintImportErrorKind::InvalidValue,
                            "ja4.format",
                        ),
                        Vec::new(),
                    ));
                }
            };
            fingerprint::import_ja4_profile(text, format, &base.settings)
        }
        Observation::QuicTransport => {
            fingerprint::import_quic_transport_profile(input, &base.settings)
        }
    };
    let imported = match imported {
        Ok(imported) => imported,
        Err(error) => {
            return Ok((
                document_error("import", error.kind(), error.field()),
                Vec::new(),
            ));
        }
    };
    let observed = imported.observed_fields().map(str::to_owned).collect();
    let supplemented = imported.supplemented_fields().map(str::to_owned).collect();
    let owner = ProfileState {
        settings: imported.into_profile(),
        definition: None,
        base: None,
    };
    Ok((
        registry()
            .lock()
            .map_err(|_| Failure::new("internal"))?
            .insert(owner, Some((observed, supplemented)))?,
        Vec::new(),
    ))
}

fn copy_document(document: Vec<u8>, capacity: usize) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    if document.len() > MAX_DOCUMENT {
        return Err(Failure::new("profile_output_limit"));
    }
    let length = document.len();
    if capacity == 0 {
        Ok((success(json!({"length": length}))?, Vec::new()))
    } else if capacity < length {
        Err(Failure::new("profile_output_limit"))
    } else {
        Ok((success(json!({"length": length}))?, document))
    }
}

// Export is an immutable size probe or a complete copy, never a partial document.
// Registry guards end before parsing/exporting or building a client.
pub(super) fn dispatch(command: &[u8], input: &[u8], capacity: usize) -> (Vec<u8>, Vec<u8>) {
    let result = (|| {
        let command: Command =
            serde_json::from_slice(command).map_err(|_| Failure::new("invalid_command"))?;
        if matches!(
            command,
            Command::Catalog { .. }
                | Command::Browser { .. }
                | Command::CatalogIds {}
                | Command::Inspect { .. }
                | Command::Export { .. }
                | Command::Release { .. }
        ) && !input.is_empty()
        {
            return Err(Failure::new("invalid_command"));
        }
        match command {
            Command::Catalog {
                identifier,
                context,
            } => {
                let owner = ProfileState::catalog(&identifier, context.as_deref())?;
                Ok((
                    registry()
                        .lock()
                        .map_err(|_| Failure::new("internal"))?
                        .insert(owner, None)?,
                    Vec::new(),
                ))
            }
            Command::Browser { selector } => {
                let definition =
                    catalog::profile(&selector).map_err(|_| Failure::new("unknown_profile"))?;
                let settings = definition
                    .instantiate_browser()
                    .map_err(|_| Failure::new("context_unavailable"))?;
                let owner = ProfileState {
                    settings,
                    definition: Some(definition),
                    base: None,
                };
                Ok((
                    registry()
                        .lock()
                        .map_err(|_| Failure::new("internal"))?
                        .insert(owner, None)?,
                    Vec::new(),
                ))
            }
            Command::CatalogIds {} => {
                let ids: Vec<_> = catalog::profiles()
                    .iter()
                    .map(|item| item.id().as_str())
                    .collect();
                Ok((success(json!(ids))?, Vec::new()))
            }
            Command::Inspect { profile } => {
                let owner = get(profile)?;
                match fingerprint::inspect_profile(&owner.settings, owner.base) {
                    Ok(value) => copy_document(value.to_string().into_bytes(), capacity),
                    Err(error) => Ok((
                        document_error("export", error.kind(), error.field()),
                        Vec::new(),
                    )),
                }
            }
            Command::Custom {} => store_custom(fingerprint::CustomProfile::from_declaration(input)),
            Command::Derived { selector } => store_custom(
                fingerprint::CustomProfile::from_browser_overrides(&selector, input),
            ),
            Command::Import {} => {
                let settings = match fingerprint::import_profile_json(input) {
                    Ok(settings) => settings,
                    Err(error) => {
                        return Ok((
                            document_error("import", error.kind(), error.field()),
                            Vec::new(),
                        ));
                    }
                };
                Ok((
                    registry()
                        .lock()
                        .map_err(|_| Failure::new("internal"))?
                        .insert(
                            ProfileState {
                                settings,
                                definition: None,
                                base: None,
                            },
                            None,
                        )?,
                    Vec::new(),
                ))
            }
            Command::ImportJa3 { base } => import_observation(base, input, Observation::Ja3),
            Command::ImportClientHello { base } => {
                import_observation(base, input, Observation::ClientHello)
            }
            Command::ImportAkamai { base } => import_observation(base, input, Observation::Akamai),
            Command::ImportJa4 { base, format } => {
                import_observation(base, input, Observation::Ja4(format))
            }
            Command::ImportQuicTransport { base } => {
                import_observation(base, input, Observation::QuicTransport)
            }
            Command::Export { profile } => {
                let owner = get(profile)?;
                let document = match fingerprint::export_profile_json(&owner.settings) {
                    Ok(document) => document,
                    Err(error) => {
                        return Ok((
                            document_error("export", error.kind(), error.field()),
                            Vec::new(),
                        ));
                    }
                };
                copy_document(document, capacity)
            }
            Command::Release { profile } => {
                registry()
                    .lock()
                    .map_err(|_| Failure::new("internal"))?
                    .owners
                    .remove(&profile);
                Ok((success(json!({}))?, Vec::new()))
            }
        }
    })();
    result.unwrap_or_else(|error| (operations::failure(error), Vec::new()))
}

#[cfg(test)]
mod tests;
