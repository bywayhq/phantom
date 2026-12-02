use phantom::{
    ClientBuilder,
    profile::{DnsAddressFailurePolicy, DnsCacheSettings, SystemDnsTtlPolicy},
};
use pyo3::{prelude::*, types::PyString};

use crate::{dns, error};

use super::{capacity, duration};

#[derive(Default)]
pub(super) enum Cache {
    #[default]
    Inherit,
    Disabled,
    Custom(DnsCacheSettings),
}

#[derive(FromPyObject)]
struct Fields<'py> {
    max_entries: Bound<'py, PyAny>,
    ttl: Bound<'py, PyAny>,
    min_record_ttl: Bound<'py, PyAny>,
    stale_grace: Bound<'py, PyAny>,
    negative_ttl: Bound<'py, PyAny>,
    system_ttl: Bound<'py, PyAny>,
    max_unusable_addresses: Bound<'py, PyAny>,
}

impl Cache {
    pub(super) fn parse(value: &Bound<'_, PyAny>) -> PyResult<Self> {
        if value.is_none() {
            return Ok(Self::Disabled);
        }
        if dns::is_inherit(value, "invalid_dns_cache")? {
            return Ok(Self::Inherit);
        }
        let fields = value
            .extract::<Fields<'_>>()
            .map_err(|_| error::input("invalid_dns_cache"))?;
        fields.into_settings().map(Self::Custom)
    }

    pub(super) fn apply(self, builder: ClientBuilder) -> ClientBuilder {
        match self {
            Self::Inherit => builder,
            Self::Disabled => builder.no_dns_cache(),
            Self::Custom(settings) => builder.dns_cache(settings),
        }
    }
}

impl Fields<'_> {
    fn into_settings(self) -> PyResult<DnsCacheSettings> {
        let max_entries = capacity(&self.max_entries, "invalid_dns_cache_max_entries")?;
        let ttl = duration(&self.ttl, "invalid_dns_cache_ttl")?;
        let min_record_ttl = duration(&self.min_record_ttl, "invalid_dns_cache_min_record_ttl")?;
        let stale_grace = duration(&self.stale_grace, "invalid_dns_cache_stale_grace")?;
        let negative_ttl = (!self.negative_ttl.is_none())
            .then(|| duration(&self.negative_ttl, "invalid_dns_cache_negative_ttl"))
            .transpose()?;
        let system_ttl = system_ttl(&self.system_ttl)?;
        let address_failure_policy = if self.max_unusable_addresses.is_none() {
            DnsAddressFailurePolicy::Ignore
        } else {
            DnsAddressFailurePolicy::Record {
                max_unusable_addresses: capacity(
                    &self.max_unusable_addresses,
                    "invalid_dns_cache_max_unusable_addresses",
                )?,
            }
        };
        Ok(DnsCacheSettings {
            max_entries,
            ttl,
            min_record_ttl,
            stale_grace,
            negative_ttl,
            system_ttl,
            address_failure_policy,
        })
    }
}

fn system_ttl(value: &Bound<'_, PyAny>) -> PyResult<SystemDnsTtlPolicy> {
    let invalid = || error::input("invalid_dns_cache_system_ttl");
    let value = value.cast_exact::<PyString>().map_err(|_| invalid())?;
    if value.len()? > "firefox_windows".len() {
        return Err(invalid());
    }
    match value.to_str().map_err(|_| invalid())? {
        "ignore" => Ok(SystemDnsTtlPolicy::Ignore),
        "firefox_windows" => Ok(SystemDnsTtlPolicy::FirefoxWindows),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn custom_policy_preserves_limits_and_ttls_in_owned_core_settings() -> PyResult<()> {
        Python::initialize();
        let settings = Python::attach(|py| {
            let settings = py.eval(
                c"__import__('types').SimpleNamespace(max_entries=3, ttl=2**64-1, min_record_ttl=0.25, stale_grace=0, negative_ttl=1.5, system_ttl='firefox_windows', max_unusable_addresses=7)",
                None,
                None,
            )?;
            settings.extract::<Fields<'_>>()?.into_settings()
        })?;
        assert_eq!(settings.max_entries.get(), 3);
        assert_eq!(settings.ttl, Duration::from_secs(u64::MAX));
        assert_eq!(settings.min_record_ttl, Duration::from_millis(250));
        assert_eq!(settings.stale_grace, Duration::ZERO);
        assert_eq!(settings.negative_ttl, Some(Duration::from_millis(1500)));
        assert_eq!(settings.system_ttl, SystemDnsTtlPolicy::FirefoxWindows);
        assert!(matches!(
            settings.address_failure_policy,
            DnsAddressFailurePolicy::Record { max_unusable_addresses }
                if max_unusable_addresses.get() == 7
        ));
        Ok(())
    }
}
