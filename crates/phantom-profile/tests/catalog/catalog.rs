//! Exact catalog selection, evidence boundaries, and existing recipe parity.

use std::convert::Infallible;

use phantom_profile::{
    ClientProfile, browser,
    catalog::{
        Browser, CatalogError, EvidenceKind, LayerSupport, ProfileLayer, RequestTemplateKind,
        profile, profiles,
    },
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type ProfileFactory = fn() -> ClientProfile;

#[test]
fn profile_for_combines_one_recipe_and_request_kind() -> TestResult {
    use phantom_profile::catalog::profile_for;

    let settings = profile_for("chrome-154-windows", RequestTemplateKind::Navigation)?;
    assert_eq!(settings.http2(), browser::chrome::v154_windows().http2());
    assert_eq!(
        settings.request_template(),
        Some(&browser::chrome::v154_windows_navigation_template())
    );
    assert!(
        profile("chrome-154-windows")?
            .instantiate(&[])?
            .request_template()
            .is_none()
    );

    assert!(matches!(
        profile_for("unknown-browser", RequestTemplateKind::Navigation),
        Err(CatalogError::UnknownProfile)
    ));
    assert!(matches!(
        profile_for("edge-153-windows", RequestTemplateKind::Fetch),
        Err(CatalogError::UnavailableTemplate {
            kind: RequestTemplateKind::Fetch,
            ..
        })
    ));
    Ok(())
}

#[test]
fn exact_lookup_never_replaces_a_missing_version_platform_or_revision() -> TestResult {
    for unknown in [
        "chrome-154",
        "chrome-latest-windows",
        "chrome-154-linux",
        "chrome-999-windows",
        "chrome-154-windows-r2",
        "curl-safari-26-macos",
        "peer/curl-impersonate/safari2601/r1",
        "Chrome-154-windows",
        "chrome/latest/windows",
        "chrome/154.0.8037.58/windows-11-26200/r1",
        "chrome/154.0.8037.97/macos-15.5-arm64/r1",
        "chrome/154.0.8037.97/windows-11-26200/r2",
        "Chrome/154.0.8037.97/windows-11-26200/r1",
        "firefox-157-windows",
        "firefox/157.0/windows-11-26200/r1",
        "",
    ] {
        assert!(matches!(
            profile(unknown),
            Err(CatalogError::UnknownProfile)
        ));
    }

    assert!(
        profiles()
            .windows(2)
            .all(|pair| pair[0].id() < pair[1].id())
    );
    for definition in profiles() {
        let selected = profile(definition.id().as_str())?;
        assert!(std::ptr::eq(selected, definition));
    }
    Ok(())
}

#[test]
fn short_selectors_keep_their_exact_recipe_identity() -> TestResult {
    let mappings = [
        ("chrome-155-linux", "chrome/155.0.0.0/linux/r1"),
        (
            "chrome-156-macos",
            "chrome/156.0.8078.48/macos-26.6.2-arm64/r1",
        ),
        (
            "chrome-156-macos-intel",
            "chrome/156.0.8078.48/macos-15.7.9-x86-64/r1",
        ),
        (
            "chrome-156-linux",
            "chrome/156.0.8078.47/ubuntu-24.04.4-wsl2/r1",
        ),
        (
            "chrome-156-windows",
            "chrome/156.0.8078.48/windows-11-26200/r1",
        ),
        (
            "chrome-157-linux",
            "chrome/157.0.8103.78/debian-12-docker/r1",
        ),
        (
            "chrome-157-macos",
            "chrome/157.0.8103.78/macos-26.7.2-arm64/r1",
        ),
        (
            "chrome-157-windows",
            "chrome/157.0.8103.78/windows-11-26200/r1",
        ),
        (
            "chrome-158-linux",
            "chrome/158.0.8127.88/debian-12-docker/r1",
        ),
        (
            "chrome-158-macos",
            "chrome/158.0.8127.37/macos-26.7.2-arm64/r1",
        ),
        (
            "chrome-158-windows",
            "chrome/158.0.8127.89/windows-11-26200/r1",
        ),
        ("safari-26-ios", "safari/26.0/ios/r1"),
        ("safari-26-macos", "safari/26.0.1/macos/r1"),
        (
            "brave-153-android",
            "brave/153.1.95.104/android-17-pixel7-emulator/r1",
        ),
        ("brave-154-windows", "brave/154.1.96.59/windows-11-26200/r1"),
        ("brave-157-windows", "brave/157.1.99.57/windows-11-26200/r1"),
        (
            "brave-158-windows",
            "brave/158.1.100.59/windows-11-26200/r1",
        ),
        (
            "chrome-154-android",
            "chrome/154.0.8037.57/android-17-pixel7-emulator/r1",
        ),
        (
            "chrome-154-macos",
            "chrome/154.0.8037.95/macos-15.5-arm64/r1",
        ),
        (
            "chrome-154-windows",
            "chrome/154.0.8037.97/windows-11-26200/r1",
        ),
        ("edge-153-windows", "edge/153.0.4234.48/windows-11-26200/r1"),
        (
            "edge-153-android",
            "edge/153.0.4234.49/android-17-pixel7-emulator/r1",
        ),
        ("edge-154-windows", "edge/154.0.4258.48/windows-11-26200/r1"),
        (
            "edge-157-windows",
            "edge/157.0.4341.60/windows-server-2025-26100/r1",
        ),
        (
            "firefox-156-android",
            "firefox/156.0.1/android-35-emulator/r1",
        ),
        (
            "firefox-162-android",
            "firefox/162.0.2/android-17-emulator/r1",
        ),
        (
            "firefox-157-windows-r2",
            "firefox/157.0/windows-11-26200/r2",
        ),
        (
            "firefox-157-windows-r3",
            "firefox/157.0/windows-11-26200/r3",
        ),
        ("firefox-162-linux", "firefox/162.0.2/ubuntu-24.04.5/r1"),
        ("firefox-162-macos", "firefox/162.0.2/macos-15.5-arm64/r1"),
        (
            "firefox-162-windows",
            "firefox/162.0.2/windows-server-2025-26100/r1",
        ),
        ("okhttp-5-android", "okhttp/5.5.1/android-17-emulator/r1"),
        (
            "opera-102-android",
            "opera/102.1.5206.90382/android-17-pixel7-emulator/r1",
        ),
        (
            "opera-136-windows",
            "opera/136.0.6008.52/windows-11-26200/r1",
        ),
        (
            "opera-139-windows",
            "opera/139.0.6053.38/windows-11-26200/r1",
        ),
    ];
    for (selector, identifier) in mappings {
        let selected = profile(selector)?;
        assert_eq!(selected.selector(), selector);
        assert_eq!(selected.id().as_str(), identifier);
        assert!(std::ptr::eq(selected, profile(identifier)?));
    }
    for definition in profiles() {
        assert!(std::ptr::eq(profile(definition.selector())?, definition));
        assert_eq!(
            profiles()
                .iter()
                .filter(|entry| entry.selector() == definition.selector())
                .count(),
            1
        );
        assert!(
            profiles()
                .iter()
                .all(|entry| entry.id().as_str() != definition.selector())
        );
    }
    Ok(())
}

#[test]
fn catalog_preserves_the_composed_factories_stored_settings() -> TestResult {
    let factories: &[(&str, ProfileFactory)] = &[
        (
            "chrome/154.0.8037.95/macos-15.5-arm64/r1",
            browser::chrome::v154_macos,
        ),
        (
            "chrome/154.0.8037.97/windows-11-26200/r1",
            browser::chrome::v154_windows,
        ),
        (
            "chrome/154.0.8037.57/android-17-pixel7-emulator/r1",
            browser::chrome::v154_android,
        ),
        (
            "chrome/157.0.8103.78/debian-12-docker/r1",
            browser::chrome::v157_linux,
        ),
        (
            "chrome/157.0.8103.78/macos-26.7.2-arm64/r1",
            browser::chrome::v157_macos,
        ),
        (
            "chrome/157.0.8103.78/windows-11-26200/r1",
            browser::chrome::v157_windows,
        ),
        (
            "chrome/158.0.8127.88/debian-12-docker/r1",
            browser::chrome::v158_linux,
        ),
        (
            "chrome/158.0.8127.37/macos-26.7.2-arm64/r1",
            browser::chrome::v158_macos,
        ),
        (
            "chrome/158.0.8127.89/windows-11-26200/r1",
            browser::chrome::v158_windows,
        ),
        (
            "edge/154.0.4258.48/windows-11-26200/r1",
            browser::edge::v154_windows,
        ),
        (
            "edge/157.0.4341.60/windows-server-2025-26100/r1",
            browser::edge::v157_windows,
        ),
        (
            "edge/153.0.4234.49/android-17-pixel7-emulator/r1",
            browser::edge::v153_android,
        ),
        (
            "brave/154.1.96.59/windows-11-26200/r1",
            browser::brave::v154_windows,
        ),
        (
            "brave/157.1.99.57/windows-11-26200/r1",
            browser::brave::v157_windows,
        ),
        (
            "brave/158.1.100.59/windows-11-26200/r1",
            browser::brave::v158_windows,
        ),
        (
            "brave/153.1.95.104/android-17-pixel7-emulator/r1",
            browser::brave::v153_android,
        ),
        (
            "firefox/157.0/windows-11-26200/r2",
            browser::firefox::v157_windows_r2,
        ),
        (
            "firefox/157.0/windows-11-26200/r3",
            browser::firefox::v157_windows,
        ),
        (
            "firefox/156.0.1/android-35-emulator/r1",
            browser::firefox::v156_android,
        ),
        (
            "opera/136.0.6008.52/windows-11-26200/r1",
            browser::opera::v136_windows,
        ),
        (
            "opera/139.0.6053.38/windows-11-26200/r1",
            browser::opera::v139_windows,
        ),
        (
            "opera/102.1.5206.90382/android-17-pixel7-emulator/r1",
            browser::opera::v102_android,
        ),
    ];
    for &(id, factory) in factories {
        let definition = profile(id)?;
        let selected = definition.instantiate(&[])?;
        assert_eq!(
            selected,
            factory(),
            "all stored settings, including order: {id}"
        );
    }
    for definition in profiles() {
        let id = definition.id();
        let selected = definition.instantiate(&[])?;
        assert!(selected.request_template().is_none());

        for evidence in definition.layers() {
            let configured = match evidence.layer() {
                ProfileLayer::TcpTls => true,
                ProfileLayer::Tcp => selected.tcp().is_some(),
                ProfileLayer::Udp => selected.udp().is_some(),
                ProfileLayer::Dns => selected.dns_cache().is_some(),
                ProfileLayer::Http1 => selected.http1().is_some(),
                ProfileLayer::Http2 => selected.http2().is_some(),
                ProfileLayer::QuicTls
                | ProfileLayer::QuicTransport
                | ProfileLayer::Http3
                | ProfileLayer::Http3Request => selected.http3().is_some(),
                ProfileLayer::ClientHints => selected.client_hints().is_some(),
                ProfileLayer::WebSocket => selected.websocket().is_some(),
                ProfileLayer::ProxyConnect => selected.proxy_connect().is_some(),
                ProfileLayer::CookiePlacement => !selected.cookie_placement().before().is_empty(),
                _ => panic!("new layer needs an independent availability control"),
            };
            assert_eq!(
                evidence.support() == LayerSupport::Configured,
                configured,
                "metadata must describe the actual configured layer: {id} {:?}",
                evidence.layer()
            );
            assert_eq!(
                definition.instantiate(&[evidence.layer()]).is_ok(),
                configured
            );
        }
    }
    Ok(())
}

#[test]
fn intentional_absence_and_unavailable_support_remain_distinct() -> TestResult {
    let firefox = profile("firefox/157.0/windows-11-26200/r2")?;
    assert_eq!(firefox.metadata().revision(), 2);
    assert_eq!(
        firefox
            .evidence(ProfileLayer::ClientHints)
            .ok_or("missing hint metadata")?
            .support(),
        LayerSupport::IntentionallyAbsent
    );
    assert_eq!(
        firefox
            .evidence(ProfileLayer::Udp)
            .ok_or("missing UDP metadata")?
            .support(),
        LayerSupport::Unavailable
    );

    let android = profile("firefox/156.0.1/android-35-emulator/r1")?;
    assert_eq!(
        android.instantiate(&[ProfileLayer::Http2]),
        Err(CatalogError::UnavailableLayer {
            profile: android.id(),
            layer: ProfileLayer::Http2
        })
    );
    assert!(android.instantiate(&[ProfileLayer::TcpTls]).is_ok());
    Ok(())
}

#[test]
fn layer_evidence_preserves_different_builds_and_unknown_host_architecture() -> TestResult {
    let chrome = profile("chrome/154.0.8037.97/windows-11-26200/r1")?;
    assert_eq!(chrome.metadata().browser(), Browser::Chrome);
    assert_eq!(chrome.metadata().build(), Some("154.0.8037.97"));
    assert_eq!(chrome.metadata().architecture(), None);

    let captured_build = |layer| -> TestResult<&'static str> {
        let reference = chrome
            .evidence(layer)
            .ok_or("missing layer")?
            .references()
            .iter()
            .find(|reference| reference.kind() == EvidenceKind::Capture)
            .ok_or("missing direct retained capture")?;
        Ok(reference.build())
    };
    assert_eq!(captured_build(ProfileLayer::TcpTls)?, "154.0.8037.58");
    assert_eq!(captured_build(ProfileLayer::ClientHints)?, "154.0.8037.97");
    Ok(())
}

#[test]
fn custom_settings_do_not_mutate_or_relabel_the_catalog_definition() -> TestResult {
    let android = profile("firefox/156.0.1/android-35-emulator/r1")?;
    let original = android.instantiate(&[])?;
    let custom = original.clone().with_http2(browser::chrome::v154_http2());
    assert!(custom.http2().is_some());
    assert_eq!(android.instantiate(&[]), Ok(original));
    assert_eq!(
        android
            .evidence(ProfileLayer::Http2)
            .ok_or("missing metadata")?
            .support(),
        LayerSupport::Unavailable
    );
    Ok(())
}

#[test]
fn catalog_leaves_opera_per_client_and_per_connection_draws_intact() -> TestResult {
    let opera = profile("opera/136.0.6008.52/windows-11-26200/r1")?;
    let mut selected = opera.instantiate(&[])?;
    let mut legacy = browser::opera::v136_windows();
    let mut selected_draws = 0;
    let mut legacy_draws = 0;
    selected.draw_per_client(|| {
        selected_draws += 1;
        Ok::<_, Infallible>(u64::MAX)
    })?;
    legacy.draw_per_client(|| {
        legacy_draws += 1;
        Ok::<_, Infallible>(u64::MAX)
    })?;

    assert_eq!(selected_draws, 1);
    assert_eq!(legacy_draws, 1);
    assert_eq!(selected, legacy);
    assert_ne!(opera.instantiate(&[])?, selected);
    Ok(())
}

#[test]
fn templates_require_an_explicit_supported_request_kind() -> TestResult {
    let chrome = profile("chrome/154.0.8037.97/windows-11-26200/r1")?;
    assert_eq!(
        chrome.request_template(RequestTemplateKind::Navigation),
        Ok(browser::chrome::v154_windows_navigation_template())
    );
    assert_eq!(
        chrome.request_template(RequestTemplateKind::FetchUpload),
        Ok(browser::chrome::v154_windows_fetch_upload_template())
    );

    let edge = profile("edge/154.0.4258.48/windows-11-26200/r1")?;
    assert_eq!(
        edge.request_template(RequestTemplateKind::Fetch),
        Ok(browser::chrome::v154_macos_fetch_template())
    );
    let historical_edge = profile("edge-153-windows")?;
    assert_eq!(
        historical_edge.request_template(RequestTemplateKind::Fetch),
        Err(CatalogError::UnavailableTemplate {
            profile: historical_edge.id(),
            kind: RequestTemplateKind::Fetch
        })
    );
    Ok(())
}
