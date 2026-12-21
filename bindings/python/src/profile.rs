//! Owned profiles and validated custom settings.

use crate::error;
use phantom::{
    PreparedRequestTemplate,
    fingerprint::{self, FingerprintImportErrorKind},
};
use phantom_profile::{
    ClientProfile, RequestTemplate,
    catalog::{self, ProfileDefinition, ProfileId, RequestTemplateKind},
};
use pyo3::{
    create_exception,
    exceptions::{PyException, PyTypeError},
    prelude::*,
    types::{PyBytes, PyBytesMethods},
};

mod catalog_metadata;

use catalog_metadata::{CatalogEntryFields, catalog_entry_fields};

create_exception!(_native, NativeProfileError, PyException);

enum ProfileSource {
    Catalog(&'static ProfileDefinition),
    Declaration(ProfileId),
    Document,
    Observation,
}

fn document_error(kind: FingerprintImportErrorKind, field: &str) -> PyErr {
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
    NativeProfileError::new_err((kind, field.to_owned()))
}

type BundleEntry = (String, NativeProfile, Vec<(String, String)>);
type BundleFields = (String, u64, String, Vec<BundleEntry>);

#[pyfunction]
pub(super) fn parse_profile_bundle(
    py: Python<'_>,
    document: &Bound<'_, PyBytes>,
) -> PyResult<BundleFields> {
    let document = document.as_bytes();
    let bundle = py
        .detach(|| fingerprint::ProfileBundle::from_json(document))
        .map_err(|error| document_error(error.kind(), error.field()))?;
    let profiles = bundle.profiles();
    let mut entries = Vec::with_capacity(profiles.len());
    for name in profiles.names() {
        let (inner, provenance) = profiles
            .get(name)
            .zip(bundle.provenance(name))
            .ok_or_else(|| error::input("invalid_profile_bundle_entry"))?;
        entries.push((
            name.to_owned(),
            NativeProfile {
                inner: inner.clone(),
                source: ProfileSource::Document,
            },
            provenance
                .iter()
                .map(|reference| {
                    (
                        reference.source().to_owned(),
                        reference.revision().to_owned(),
                    )
                })
                .collect(),
        ));
    }
    Ok((
        bundle.id().to_owned(),
        bundle.revision(),
        bundle.sha256().to_owned(),
        entries,
    ))
}

pub(super) fn template_kind(context: &str) -> PyResult<RequestTemplateKind> {
    fingerprint::parse_profile_context(context).ok_or_else(|| error::input("invalid_context"))
}

#[pyclass(frozen)]
pub(super) struct NativeProfile {
    inner: ClientProfile,
    source: ProfileSource,
}

#[pyclass(frozen)]
pub(super) struct NativeRequestTemplate {
    pub(super) inner: PreparedRequestTemplate,
}

#[pymethods]
impl NativeRequestTemplate {
    #[staticmethod]
    fn from_profile(py: Python<'_>, profile: &NativeProfile, context: &str) -> PyResult<Self> {
        let inner = py.detach(|| {
            let template = profile.select_request_template(context)?;
            PreparedRequestTemplate::new(template)
                .map_err(|_| error::input("invalid_request_template"))
        })?;
        Ok(Self { inner })
    }
}

#[pymethods]
impl NativeProfile {
    #[staticmethod]
    #[pyo3(signature = (exact_id, context=None))]
    fn from_catalog(exact_id: &str, context: Option<&str>) -> PyResult<Self> {
        let definition = catalog::profile(exact_id).map_err(|_| error::input("unknown_profile"))?;
        let mut inner = definition
            .instantiate(&[])
            .map_err(|_| error::input("invalid_profile"))?
            .without_request_template();
        if let Some(context) = context {
            inner = inner.with_request_template(
                definition
                    .request_template(template_kind(context)?)
                    .map_err(|_| error::input("context_unavailable"))?,
            );
        }
        Ok(Self {
            inner,
            source: ProfileSource::Catalog(definition),
        })
    }

    #[staticmethod]
    #[pyo3(signature = (selector, overrides=None))]
    fn browser(
        py: Python<'_>,
        selector: &str,
        overrides: Option<&Bound<'_, PyBytes>>,
    ) -> PyResult<Self> {
        if let Some(overrides) = overrides {
            let input = overrides.as_bytes();
            let custom = py
                .detach(|| fingerprint::CustomProfile::from_browser_overrides(selector, input))
                .map_err(|error| document_error(error.kind(), error.field()))?;
            return Ok(Self::from_custom(custom));
        }

        let definition = catalog::profile(selector).map_err(|_| error::input("unknown_profile"))?;
        let inner = definition
            .instantiate_browser()
            .map_err(|_| error::input("context_unavailable"))?;
        Ok(Self {
            inner,
            source: ProfileSource::Catalog(definition),
        })
    }

    #[staticmethod]
    fn catalog_ids() -> Vec<&'static str> {
        catalog::profiles()
            .iter()
            .map(|item| item.id().as_str())
            .collect()
    }

    #[staticmethod]
    fn catalog_entries() -> PyResult<Vec<CatalogEntryFields>> {
        catalog::profiles()
            .iter()
            .map(catalog_entry_fields)
            .collect()
    }

    #[staticmethod]
    fn catalog_entry(name: &str) -> PyResult<CatalogEntryFields> {
        let definition = catalog::profile(name).map_err(|_| error::input("unknown_profile"))?;
        catalog_entry_fields(definition)
    }

    #[staticmethod]
    fn from_declaration(py: Python<'_>, input: &Bound<'_, PyBytes>) -> PyResult<Self> {
        let input = input.as_bytes();
        let custom = py
            .detach(|| fingerprint::CustomProfile::from_declaration(input))
            .map_err(|error| document_error(error.kind(), error.field()))?;
        Ok(Self::from_custom(custom))
    }

    fn inspect_json(&self, py: Python<'_>) -> PyResult<Vec<u8>> {
        let base = match self.source {
            ProfileSource::Declaration(base) => Some(base),
            _ => None,
        };
        py.detach(|| {
            fingerprint::inspect_profile(&self.inner, base)
                .map(|value| value.to_string().into_bytes())
        })
        .map_err(|error| document_error(error.kind(), error.field()))
    }

    #[staticmethod]
    fn import_json(py: Python<'_>, input: &Bound<'_, PyBytes>) -> PyResult<Self> {
        // PyBytes is immutable and remains owned by this call while Rust parses.
        let input = input.as_bytes();
        let inner = py
            .detach(|| fingerprint::import_profile_json(input))
            .map_err(|error| document_error(error.kind(), error.field()))?;
        Ok(Self {
            inner,
            source: ProfileSource::Document,
        })
    }

    #[staticmethod]
    fn import_ja3(py: Python<'_>, input: &str, base: &Self) -> PyResult<ImportResult> {
        py.detach(|| fingerprint::import_ja3_profile(input, &base.inner))
            .map(import_result)
            .map_err(|error| document_error(error.kind(), error.field()))
    }

    #[staticmethod]
    fn import_client_hello(
        py: Python<'_>,
        input: &Bound<'_, PyBytes>,
        base: &Self,
    ) -> PyResult<ImportResult> {
        let input = input.as_bytes();
        py.detach(|| fingerprint::import_client_hello_profile(input, &base.inner))
            .map(import_result)
            .map_err(|error| document_error(error.kind(), error.field()))
    }

    #[staticmethod]
    fn import_akamai(py: Python<'_>, input: &str, base: &Self) -> PyResult<ImportResult> {
        py.detach(|| fingerprint::import_akamai_profile(input, &base.inner))
            .map(import_result)
            .map_err(|error| document_error(error.kind(), error.field()))
    }

    #[staticmethod]
    fn import_ja4(
        py: Python<'_>,
        input: &str,
        format: &str,
        base: &Self,
    ) -> PyResult<ImportResult> {
        let format = match format {
            "sorted" => fingerprint::Ja4RawFormat::Sorted,
            "original" => fingerprint::Ja4RawFormat::Original,
            _ => {
                return Err(document_error(
                    FingerprintImportErrorKind::InvalidValue,
                    "ja4.format",
                ));
            }
        };
        py.detach(|| fingerprint::import_ja4_profile(input, format, &base.inner))
            .map(import_result)
            .map_err(|error| document_error(error.kind(), error.field()))
    }

    #[staticmethod]
    fn import_quic_transport(
        py: Python<'_>,
        input: &Bound<'_, PyBytes>,
        base: &Self,
    ) -> PyResult<ImportResult> {
        let input = input.as_bytes();
        py.detach(|| fingerprint::import_quic_transport_profile(input, &base.inner))
            .map(import_result)
            .map_err(|error| document_error(error.kind(), error.field()))
    }

    fn export_json(&self, py: Python<'_>) -> PyResult<Vec<u8>> {
        py.detach(|| fingerprint::export_profile_json(&self.inner))
            .map_err(|error| document_error(error.kind(), error.field()))
    }

    #[getter]
    fn catalog_id(&self) -> Option<&'static str> {
        match self.source {
            ProfileSource::Catalog(definition) => Some(definition.id().as_str()),
            _ => None,
        }
    }

    #[getter]
    fn catalog_metadata(&self) -> PyResult<Option<CatalogEntryFields>> {
        match self.source {
            ProfileSource::Catalog(definition) => catalog_entry_fields(definition).map(Some),
            _ => Ok(None),
        }
    }
}

type ImportResult = (NativeProfile, Vec<String>, Vec<String>);

fn import_result(imported: fingerprint::ImportedProfile) -> ImportResult {
    let observed = imported.observed_fields().map(str::to_owned).collect();
    let supplemented = imported.supplemented_fields().map(str::to_owned).collect();
    (
        NativeProfile {
            inner: imported.into_profile(),
            source: ProfileSource::Observation,
        },
        observed,
        supplemented,
    )
}

impl NativeProfile {
    fn from_custom(custom: fingerprint::CustomProfile) -> Self {
        Self {
            source: ProfileSource::Declaration(custom.base()),
            inner: custom.into_profile(),
        }
    }

    fn for_client(&self, context: Option<&str>) -> PyResult<ClientProfile> {
        match context {
            None | Some("raw") => Ok(self.inner.clone().without_request_template()),
            Some("profile") if self.inner.request_template().is_some() => Ok(self.inner.clone()),
            Some("profile") => Err(error::input("context_unavailable")),
            Some(context) => {
                let template = self.select_request_template(context)?;
                Ok(self.inner.clone().with_request_template(template))
            }
        }
    }

    fn select_request_template(&self, context: &str) -> PyResult<RequestTemplate> {
        if context == "profile" {
            return self
                .inner
                .request_template()
                .cloned()
                .ok_or_else(|| error::input("context_unavailable"));
        }
        let kind = template_kind(context)?;
        match self.source {
            ProfileSource::Catalog(definition) => definition.request_template(kind).ok(),
            ProfileSource::Declaration(_) | ProfileSource::Document => self
                .inner
                .request_contexts()
                .find(|(context, _)| *context == kind)
                .map(|(_, template)| template.as_ref().clone()),
            ProfileSource::Observation => None,
        }
        .ok_or_else(|| error::input("context_unavailable"))
    }
}

pub(super) fn select(input: &Bound<'_, PyAny>, context: Option<&str>) -> PyResult<ClientProfile> {
    if let Ok(id) = input.extract::<&str>() {
        return NativeProfile::from_catalog(id, None)?.for_client(context);
    }
    let profile = input
        .extract::<PyRef<'_, NativeProfile>>()
        .map_err(|_| PyTypeError::new_err("profile must be an exact catalog ID or Profile"))?;
    profile.for_client(context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_client_hello_reaches_owned_profile_without_capture_identity() -> PyResult<()> {
        let fixture = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/tls/chrome/154.0.8037.58/windows-11-26200/client-hello.txt"
        ));
        let record = fixture
            .lines()
            .find_map(|line| line.strip_prefix("record_0_hex="))
            .ok_or_else(|| error::input("test_capture_missing"))?;
        let bytes = record
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let value =
                    std::str::from_utf8(pair).map_err(|_| error::input("test_capture_hex"))?;
                u8::from_str_radix(value, 16).map_err(|_| error::input("test_capture_hex"))
            })
            .collect::<PyResult<Vec<_>>>()?;
        Python::initialize();
        Python::attach(|py| {
            let base = NativeProfile::from_catalog(
                "chrome/154.0.8037.97/windows-11-26200/r1",
                Some("fetch"),
            )?;
            let (profile, observed, supplemented) =
                NativeProfile::import_client_hello(py, &PyBytes::new(py, &bytes[5..]), &base)?;
            assert_eq!(profile.catalog_id(), None);
            assert!(observed.iter().any(|field| field == "tls.versions"));
            assert!(
                supplemented
                    .iter()
                    .any(|field| field == "tls.requested_trust_anchor_ids")
            );
            assert_eq!(profile.inner.http2(), base.inner.http2());
            assert_eq!(
                profile.inner.request_template(),
                base.inner.request_template()
            );
            let exported = profile.export_json(py)?;
            let restored = NativeProfile::import_json(py, &PyBytes::new(py, &exported))?;
            assert_eq!(restored.inner, profile.inner);
            assert!(
                !exported
                    .windows(b"server.phantom.test".len())
                    .any(|value| value == b"server.phantom.test")
            );
            Ok(())
        })
    }
}
