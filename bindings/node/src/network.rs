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
mod tests {
    use super::*;

    use napi::bindgen_prelude::BigInt;

    use crate::ffi::{DnsAddressFailureOptions, HostOverrideOptions};

    fn configure(options: NetworkOptions) -> Result<ClientBuilder> {
        let profile = phantom_profile::browser::chrome::v154_windows();
        let dns_cache = profile.dns_cache().copied();
        apply(phantom::Client::builder(profile), options, dns_cache)
    }

    #[test]
    fn cache_overrides_keep_unset_profile_fields_and_allow_negative_caching_off() -> Result<()> {
        let profile = phantom_profile::browser::firefox::v157_dns_cache();
        assert_eq!(
            dns_cache(DnsCacheOptions::default(), Some(profile))?,
            profile
        );
        let settings = dns_cache(
            DnsCacheOptions {
                ttl_ms: Some(8.5),
                negative_ttl_ms: Some(Either::B(false)),
                ..DnsCacheOptions::default()
            },
            Some(profile),
        )?;
        assert_eq!(
            settings,
            DnsCacheSettings {
                ttl: Duration::from_micros(8500),
                negative_ttl: None,
                ..profile
            }
        );
        Ok(())
    }

    #[test]
    fn cache_without_profile_requires_both_base_fields_and_starts_neutral() -> Result<()> {
        for options in [
            DnsCacheOptions::default(),
            DnsCacheOptions {
                max_entries: Some(BigInt::from(3_u64)),
                ..DnsCacheOptions::default()
            },
            DnsCacheOptions {
                ttl_ms: Some(0.0),
                ..DnsCacheOptions::default()
            },
        ] {
            assert!(dns_cache(options, None).err().is_some_and(|error| {
                error.reason.starts_with("PHANTOM:InvalidConfiguration:")
            }));
        }

        let settings = dns_cache(
            DnsCacheOptions {
                max_entries: Some(BigInt::from(3_u64)),
                ttl_ms: Some(0.0),
                ..DnsCacheOptions::default()
            },
            None,
        )?;
        assert_eq!(settings.max_entries.get(), 3);
        assert_eq!(settings.ttl, Duration::ZERO);
        assert_eq!(settings.min_record_ttl, Duration::ZERO);
        assert_eq!(settings.stale_grace, Duration::ZERO);
        assert_eq!(settings.negative_ttl, None);
        assert_eq!(settings.system_ttl, SystemDnsTtlPolicy::Ignore);
        assert_eq!(
            settings.address_failure_policy,
            DnsAddressFailurePolicy::Ignore
        );
        Ok(())
    }

    #[test]
    fn cache_maps_fractional_durations_and_explicit_policies() -> Result<()> {
        let settings = dns_cache(
            DnsCacheOptions {
                max_entries: Some(BigInt::from(19_u64)),
                ttl_ms: Some(0.25),
                min_record_ttl_ms: Some(15.5),
                stale_grace_ms: Some(12.75),
                negative_ttl_ms: Some(Either::A(3.125)),
                system_ttl: Some("firefox-windows".into()),
                address_failure_policy: Some(Either::B(DnsAddressFailureOptions {
                    max_unusable_addresses: BigInt::from(29_u64),
                })),
            },
            None,
        )?;
        assert_eq!(settings.max_entries.get(), 19);
        assert_eq!(settings.ttl, Duration::from_micros(250));
        assert_eq!(settings.min_record_ttl, Duration::from_micros(15500));
        assert_eq!(settings.stale_grace, Duration::from_micros(12750));
        assert_eq!(settings.negative_ttl, Some(Duration::from_micros(3125)));
        assert_eq!(settings.system_ttl, SystemDnsTtlPolicy::FirefoxWindows);
        assert!(matches!(
            settings.address_failure_policy,
            DnsAddressFailurePolicy::Record { max_unusable_addresses }
                if max_unusable_addresses.get() == 29
        ));

        let reset = dns_cache(
            DnsCacheOptions {
                min_record_ttl_ms: Some(0.0),
                negative_ttl_ms: Some(Either::A(0.0)),
                system_ttl: Some("ignore".into()),
                address_failure_policy: Some(Either::A("ignore".into())),
                ..DnsCacheOptions::default()
            },
            Some(settings),
        )?;
        assert_eq!(reset.min_record_ttl, Duration::ZERO);
        assert_eq!(reset.negative_ttl, Some(Duration::ZERO));
        assert_eq!(reset.system_ttl, SystemDnsTtlPolicy::Ignore);
        assert_eq!(
            reset.address_failure_policy,
            DnsAddressFailurePolicy::Ignore
        );
        Ok(())
    }

    #[test]
    fn cache_rejects_invalid_durations_and_preserves_maximum_safe_milliseconds() -> Result<()> {
        let profile = Some(phantom_profile::browser::chrome::v154_dns_cache());
        for milliseconds in [
            -0.5,
            f64::NAN,
            f64::INFINITY,
            MAXIMUM_SAFE_MILLISECONDS + 1.0,
        ] {
            let options = DnsCacheOptions {
                min_record_ttl_ms: Some(milliseconds),
                ..DnsCacheOptions::default()
            };
            assert!(dns_cache(options, profile).err().is_some_and(|error| {
                error.reason.starts_with("PHANTOM:InvalidConfiguration:")
            }));
        }
        assert_eq!(
            cache_duration(MAXIMUM_SAFE_MILLISECONDS)?,
            Duration::from_millis(9_007_199_254_740_991)
        );
        Ok(())
    }

    #[test]
    fn cache_rejects_invalid_counts_booleans_and_policies_without_echoing_input() {
        for options in [
            DnsCacheOptions {
                max_entries: Some(BigInt::from(0_u64)),
                ..DnsCacheOptions::default()
            },
            DnsCacheOptions {
                address_failure_policy: Some(Either::B(DnsAddressFailureOptions {
                    max_unusable_addresses: BigInt {
                        sign_bit: false,
                        words: vec![0, 1],
                    },
                })),
                ..DnsCacheOptions::default()
            },
        ] {
            assert!(
                dns_cache(
                    options,
                    Some(phantom_profile::browser::chrome::v154_dns_cache())
                )
                .err()
                .is_some_and(|error| error.reason.starts_with("PHANTOM:InvalidArgument:"))
            );
        }

        for options in [
            DnsCacheOptions {
                negative_ttl_ms: Some(Either::B(true)),
                ..DnsCacheOptions::default()
            },
            DnsCacheOptions {
                system_ttl: Some("private-value".into()),
                ..DnsCacheOptions::default()
            },
            DnsCacheOptions {
                address_failure_policy: Some(Either::A("private-value".into())),
                ..DnsCacheOptions::default()
            },
        ] {
            assert!(!format!("{options:?}").contains("private-value"));
            assert!(
                dns_cache(
                    options,
                    Some(phantom_profile::browser::chrome::v154_dns_cache())
                )
                .err()
                .is_some_and(|error| error
                    .reason
                    .starts_with("PHANTOM:InvalidConfiguration:")
                    && !error.reason.contains("private-value"))
            );
        }
    }

    #[test]
    fn cache_inherits_when_omitted_disables_with_false_and_rejects_true() -> Result<()> {
        assert!(
            format!("{:?}", configure(NetworkOptions::default())?).contains("dns_cache: Some(")
        );
        let disabled = configure(NetworkOptions {
            dns_cache: Some(Either::A(false)),
            ..NetworkOptions::default()
        })?;
        assert!(format!("{disabled:?}").contains("dns_cache: None"));
        let invalid = configure(NetworkOptions {
            dns_cache: Some(Either::A(true)),
            ..NetworkOptions::default()
        });
        assert!(
            invalid
                .err()
                .is_some_and(|error| { error.reason.starts_with("PHANTOM:InvalidConfiguration:") })
        );
        Ok(())
    }

    #[test]
    fn explicit_cache_settings_require_dns_and_cannot_be_combined_with_unix_sockets() {
        let options = NetworkOptions {
            dns_cache: Some(Either::B(DnsCacheOptions::default())),
            ..socket_options("private-path")
        };
        let error = configure(options).err();
        assert!(error.is_some_and(|error| error.reason
            == "PHANTOM:InvalidConfiguration:dnsCache options cannot be combined with unixSocket"));
    }

    #[test]
    fn native_boundary_checks_aggregate_limits_before_address_parsing() {
        let options = NetworkOptions {
            host_overrides: Some(vec![HostOverrideOptions {
                host: "x".repeat(65536),
                addresses: vec!["invalid".into()],
            }]),
            ..NetworkOptions::default()
        };
        let error = configure(options).err();
        assert!(error.is_some_and(|error| error.reason.starts_with("PHANTOM:InputLimit:")));

        let options = NetworkOptions {
            host_overrides: Some(vec![HostOverrideOptions {
                host: "example.invalid".into(),
                addresses: vec![String::new(); 1024],
            }]),
            ..NetworkOptions::default()
        };
        let error = configure(options).err();
        assert!(error.is_some_and(|error| error.reason.starts_with("PHANTOM:InputLimit:")));
    }

    #[test]
    fn native_invalid_addresses_are_redacted() {
        for value in ["private supplied input", "fe80::1%private-interface"] {
            let error = address(value).err();
            assert!(error.is_some_and(|error| error.reason
                == "PHANTOM:InvalidConfiguration:network address must be an unscoped IP literal"));
        }
    }

    fn socket_options(path: &str) -> NetworkOptions {
        NetworkOptions {
            unix_socket: Some(path.into()),
            ..NetworkOptions::default()
        }
    }

    #[test]
    fn native_unix_paths_are_bounded_and_invalid_values_are_redacted() {
        for path in ["", "private\0path"] {
            let error = configure(socket_options(path)).err();
            assert!(error.is_some_and(|error| error.reason
                == "PHANTOM:InvalidConfiguration:unixSocket must be a nonempty UTF-8 pathname without NUL"));
        }
        let mut options = socket_options(&"x".repeat(MAXIMUM_BYTES));
        options.interface = Some("x".into());
        assert!(
            configure(options)
                .err()
                .is_some_and(|error| error.reason.starts_with("PHANTOM:InputLimit:"))
        );
        assert!(!format!("{:?}", socket_options("private-path")).contains("private-path"));
    }

    #[cfg(not(unix))]
    #[test]
    fn native_unix_socket_rejects_unsupported_hosts_before_construction() {
        let error = configure(socket_options("private-path")).err();
        assert!(
            error.is_some_and(|error| error.reason
                == "PHANTOM:UnsupportedPlatform:unixSocket requires a Unix host")
        );
    }

    #[cfg(unix)]
    #[test]
    fn native_unix_socket_preserves_core_policy_conflicts() -> Result<()> {
        let mut options = socket_options("/not-opened.sock");
        options.local_addresses = Some(vec!["127.0.0.1".into()]);
        let result = configure(options)?.build();
        assert!(result.is_err());
        assert!(
            configure(socket_options("/not-opened.sock"))?
                .build()
                .is_ok()
        );
        Ok(())
    }
}
