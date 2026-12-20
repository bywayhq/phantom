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
        assert!(
            dns_cache(options, None)
                .err()
                .is_some_and(|error| { error.reason.starts_with("PHANTOM:InvalidConfiguration:") })
        );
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
        assert!(
            dns_cache(options, profile)
                .err()
                .is_some_and(|error| { error.reason.starts_with("PHANTOM:InvalidConfiguration:") })
        );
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
    assert!(format!("{:?}", configure(NetworkOptions::default())?).contains("dns_cache: Some("));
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
    assert!(error.is_some_and(
        |error| error.reason == "PHANTOM:UnsupportedPlatform:unixSocket requires a Unix host"
    ));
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
