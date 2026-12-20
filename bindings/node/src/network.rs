//! Client discovery, DNS cache, host overrides and socket source selection.

use std::{net::IpAddr, time::Duration};

use napi::{Result, bindgen_prelude::Either};
use phantom::ClientBuilder;
use phantom_profile::{DnsAddressFailurePolicy, DnsCacheSettings, SystemDnsTtlPolicy};

use crate::{
    error::failure,
    ffi::{DnsCacheOptions, NetworkOptions, positive_count},
};

const MAXIMUM_BYTES: usize = 65536;
const MAXIMUM_ENTRIES: usize = 1024;
const MAXIMUM_SAFE_MILLISECONDS: f64 = 9_007_199_254_740_991.0;

pub(crate) fn apply(
    mut builder: ClientBuilder,
    options: NetworkOptions,
    profile_dns_cache: Option<DnsCacheSettings>,
) -> Result<ClientBuilder> {
    let max_alt_svc_origins = options
        .max_alt_svc_origins
        .map(positive_count)
        .transpose()?;
    if let Some(maximum) = max_alt_svc_origins {
        builder = builder.alt_svc(maximum);
    }
    if let Some(Either::A(discovery)) = options.https_record_discovery {
        if options.unix_socket.is_some() {
            return Err(failure(
                "InvalidConfiguration",
                "httpsRecordDiscovery cannot be combined with unixSocket",
            ));
        }
        if max_alt_svc_origins.is_none() {
            return Err(failure(
                "InvalidConfiguration",
                "httpsRecordDiscovery requires maxAltSvcOrigins",
            ));
        }
        builder = builder.https_record_discovery(discovery.resolver()?);
    }
    match options.dns_cache {
        None => {}
        Some(Either::A(false)) => builder = builder.no_dns_cache(),
        Some(Either::A(true)) => {
            return Err(failure(
                "InvalidConfiguration",
                "dnsCache must be false or a cache configuration",
            ));
        }
        Some(Either::B(cache)) => {
            if options.unix_socket.is_some() {
                return Err(failure(
                    "InvalidConfiguration",
                    "dnsCache options cannot be combined with unixSocket",
                ));
            }
            builder = builder.dns_cache(dns_cache(cache, profile_dns_cache)?);
        }
    }
    let overrides = options.host_overrides.unwrap_or_default();
    let locals = options.local_addresses.unwrap_or_default();
    let mut entries = overrides.len().saturating_add(locals.len());
    let mut bytes = options.interface.as_ref().map_or(0, String::len);
    bytes = bytes.saturating_add(options.unix_socket.as_ref().map_or(0, String::len));
    for entry in &overrides {
        entries = entries.saturating_add(entry.addresses.len());
        bytes = bytes.saturating_add(entry.host.len());
        for address in &entry.addresses {
            bytes = bytes.saturating_add(address.len());
        }
    }
    for address in &locals {
        bytes = bytes.saturating_add(address.len());
    }
    if entries > MAXIMUM_ENTRIES || bytes > MAXIMUM_BYTES {
        return Err(failure(
            "InputLimit",
            "network configuration exceeds its input limit",
        ));
    }

    for entry in overrides {
        let addresses = entry
            .addresses
            .iter()
            .map(|value| address(value))
            .collect::<Result<Vec<_>>>()?;
        builder = builder.resolve(&entry.host, addresses);
    }
    for value in locals {
        builder = builder.local_address(address(&value)?);
    }
    if let Some(name) = options.interface {
        builder = builder.interface(&name);
    }
    if let Some(path) = options.unix_socket {
        if path.is_empty() || path.contains('\0') {
            return Err(failure(
                "InvalidConfiguration",
                "unixSocket must be a nonempty UTF-8 pathname without NUL",
            ));
        }
        #[cfg(unix)]
        {
            builder = builder.tcp_connector(phantom::TcpConnector::unix_socket(path));
        }
        #[cfg(not(unix))]
        {
            return Err(failure(
                "UnsupportedPlatform",
                "unixSocket requires a Unix host",
            ));
        }
    }
    if options.public_only.unwrap_or(false) {
        builder = builder.destination_policy(phantom::DestinationPolicy::public_only());
    }
    Ok(builder)
}

fn dns_cache(
    options: DnsCacheOptions,
    profile: Option<DnsCacheSettings>,
) -> Result<DnsCacheSettings> {
    let max_entries = options.max_entries.map(positive_count).transpose()?;
    let ttl = options.ttl_ms.map(cache_duration).transpose()?;
    let missing_profile_defaults = || {
        failure(
            "InvalidConfiguration",
            "dnsCache needs maxEntries and ttlMs when the profile has no cache",
        )
    };
    let mut settings = match profile {
        Some(profile) => DnsCacheSettings {
            max_entries: max_entries.unwrap_or(profile.max_entries),
            ttl: ttl.unwrap_or(profile.ttl),
            ..profile
        },
        None => DnsCacheSettings {
            max_entries: max_entries.ok_or_else(missing_profile_defaults)?,
            ttl: ttl.ok_or_else(missing_profile_defaults)?,
            min_record_ttl: Duration::ZERO,
            stale_grace: Duration::ZERO,
            negative_ttl: None,
            address_failure_policy: DnsAddressFailurePolicy::Ignore,
            system_ttl: SystemDnsTtlPolicy::Ignore,
        },
    };

    if let Some(milliseconds) = options.min_record_ttl_ms {
        settings.min_record_ttl = cache_duration(milliseconds)?;
    }
    if let Some(milliseconds) = options.stale_grace_ms {
        settings.stale_grace = cache_duration(milliseconds)?;
    }
    if let Some(negative) = options.negative_ttl_ms {
        settings.negative_ttl = match negative {
            Either::A(milliseconds) => Some(cache_duration(milliseconds)?),
            Either::B(false) => None,
            Either::B(true) => {
                return Err(failure(
                    "InvalidConfiguration",
                    "negativeTtlMs must be a duration or false",
                ));
            }
        };
    }
    if let Some(system_ttl) = options.system_ttl {
        settings.system_ttl = match system_ttl.as_str() {
            "ignore" => SystemDnsTtlPolicy::Ignore,
            "firefox-windows" => SystemDnsTtlPolicy::FirefoxWindows,
            _ => {
                return Err(failure(
                    "InvalidConfiguration",
                    "systemTtl must be ignore or firefox-windows",
                ));
            }
        };
    }
    if let Some(policy) = options.address_failure_policy {
        settings.address_failure_policy = match policy {
            Either::A(value) if value == "ignore" => DnsAddressFailurePolicy::Ignore,
            Either::A(_) => {
                return Err(failure(
                    "InvalidConfiguration",
                    "addressFailurePolicy must be ignore or specify maxUnusableAddresses",
                ));
            }
            Either::B(policy) => DnsAddressFailurePolicy::Record {
                max_unusable_addresses: positive_count(policy.max_unusable_addresses)?,
            },
        };
    }
    Ok(settings)
}

fn cache_duration(milliseconds: f64) -> Result<Duration> {
    if !(0.0..=MAXIMUM_SAFE_MILLISECONDS).contains(&milliseconds) {
        return Err(failure(
            "InvalidConfiguration",
            "DNS cache durations must be finite and within the safe millisecond range",
        ));
    }
    let whole = Duration::from_millis(milliseconds as u64);
    let fractional = Duration::from_nanos((milliseconds.fract() * 1_000_000.0).round() as u64);
    Ok(whole + fractional)
}

fn address(value: &str) -> Result<IpAddr> {
    value.parse().map_err(|_| {
        failure(
            "InvalidConfiguration",
            "network address must be an unscoped IP literal",
        )
    })
}

#[cfg(test)]
mod tests;
