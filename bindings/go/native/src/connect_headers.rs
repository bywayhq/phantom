//! Ordered CONNECT field templates supplied by the Go route.

use base64::{Engine, engine::general_purpose::STANDARD};
use http::header::{
    CONTENT_LENGTH, HOST, HeaderName, HeaderValue, PROXY_AUTHORIZATION, TRANSFER_ENCODING,
};
use phantom::{HttpConnectHeader, RequestHeader};
use serde::Deserialize;

use crate::error::Failure;

const MAX_HEADERS: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WireHeader {
    kind: u64,
    name: String,
    value: Option<String>,
    #[serde(default)]
    sensitive: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum ConnectHeaders {
    Rows(Vec<WireHeader>),
    // A valid JSON command can carry an invalid template. Report the template
    // error at route validation, where the proxy and credential mode are known.
    Invalid(serde::de::IgnoredAny),
}

impl ConnectHeaders {
    pub(super) fn into_headers(
        self,
        managed_auth: bool,
    ) -> Result<Vec<HttpConnectHeader>, Failure> {
        let Self::Rows(rows) = self else {
            return Err(invalid());
        };
        if rows.len() > MAX_HEADERS {
            return Err(invalid());
        }
        let mut fields = Vec::with_capacity(rows.len());
        let mut authorities = 0;
        let mut auth_slots = 0;
        for row in rows {
            let name = HeaderName::from_bytes(row.name.as_bytes()).map_err(|_| invalid())?;
            if !row.name.eq_ignore_ascii_case(name.as_str()) {
                return Err(invalid());
            }
            let value = row.value.as_deref().unwrap_or_default();
            fields.push(match row.kind {
                1 => {
                    if name == HOST
                        || name == CONTENT_LENGTH
                        || name == TRANSFER_ENCODING
                        || (managed_auth && name == PROXY_AUTHORIZATION)
                    {
                        return Err(invalid());
                    }
                    let value = STANDARD.decode(value).map_err(|_| invalid())?;
                    HeaderValue::from_bytes(&value).map_err(|_| invalid())?;
                    let field = RequestHeader::new(row.name, value);
                    HttpConnectHeader::field(if row.sensitive {
                        field.sensitive()
                    } else {
                        field
                    })
                }
                2 if name == HOST && value.is_empty() && !row.sensitive => {
                    authorities += 1;
                    HttpConnectHeader::authority(row.name)
                }
                3 if name == PROXY_AUTHORIZATION && value.is_empty() && !row.sensitive => {
                    auth_slots += 1;
                    HttpConnectHeader::proxy_authorization(row.name)
                }
                _ => return Err(invalid()),
            });
        }
        if authorities != 1 || auth_slots != usize::from(managed_auth) {
            return Err(invalid());
        }
        Ok(fields)
    }
}

fn invalid() -> Failure {
    Failure::new("invalid_connect_headers")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::NativeClient;
    use serde_json::json;

    #[test]
    fn cold_client_requires_an_ordinary_proxy_for_connect_headers() -> Result<(), serde_json::Error>
    {
        let host = json!([{"kind": 2, "name": "Host"}]);
        for (proxy, headers, connect_udp, kind) in [
            (
                Some("https://proxy.example"),
                json!([{"kind": 2, "name": "Host", "sensitive": "wrong"}]),
                None,
                "invalid_connect_headers",
            ),
            (None, host.clone(), None, "invalid_connect_headers"),
            (
                Some("socks5://proxy.example"),
                host.clone(),
                None,
                "invalid_connect_headers",
            ),
            (
                None,
                host,
                Some(json!({"template": "https://proxy.example/udp/{target_host}/{target_port}/"})),
                "conflicting_proxy_route",
            ),
        ] {
            let config = serde_json::from_value(json!({
                "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
                "protocol": "h1", "cookies": false, "proxy": proxy,
                "connect_headers": headers, "connect_udp": connect_udp,
            }))?;
            assert_eq!(
                NativeClient::new(config).err().map(|error| error.kind),
                Some(kind)
            );
        }
        Ok(())
    }

    #[test]
    fn converts_ordered_names_raw_bytes_and_sensitivity() -> Result<(), Failure> {
        let headers: ConnectHeaders = serde_json::from_str(
            r#"[
                {"kind":1,"name":"X-Marker","value":"gP8=","sensitive":true},
                {"kind":3,"name":"pRoXy-AuThOrIzAtIoN","value":"","sensitive":false},
                {"kind":2,"name":"hOsT"},
                {"kind":1,"name":"X-Marker"}
            ]"#,
        )
        .map_err(|_| invalid())?;
        let fields = headers.into_headers(true)?;
        assert_eq!(
            fields,
            [
                HttpConnectHeader::field(
                    RequestHeader::new("X-Marker", vec![0x80, 0xff]).sensitive()
                ),
                HttpConnectHeader::proxy_authorization("pRoXy-AuThOrIzAtIoN"),
                HttpConnectHeader::authority("hOsT"),
                HttpConnectHeader::field(RequestHeader::new("X-Marker", b"")),
            ]
        );
        Ok(())
    }

    #[test]
    fn rejects_incomplete_or_malformed_templates() -> Result<(), serde_json::Error> {
        let host = json!({"kind": 2, "name": "Host"});
        let auth = json!({"kind": 3, "name": "Proxy-Authorization"});
        for (template, managed_auth) in [
            (json!({}), false),
            (json!([]), false),
            (json!([host, host]), false),
            (json!([host, auth]), false),
            (json!([host, auth, auth]), true),
            (json!([host]), true),
            (json!([{"kind": 2, "name": "X-Name"}]), false),
            (json!([{"kind": 2, "name": "Host", "value": "aA=="}]), false),
            (
                json!([host, {"kind": 3, "name": "Proxy-Authorization", "sensitive": true}]),
                true,
            ),
            (json!([host, {"kind": 1, "name": "Host"}]), false),
            (json!([host, {"kind": 1, "name": "Content-Length"}]), false),
            (
                json!([host, {"kind": 1, "name": "Transfer-Encoding"}]),
                false,
            ),
            (
                json!([host, auth, {"kind": 1, "name": "proxy-authorization"}]),
                true,
            ),
            (json!([host, {"kind": 1, "name": "bad name"}]), false),
            (
                json!([host, {"kind": 1, "name": "X-Name", "value": "(invalid)"}]),
                false,
            ),
            (
                json!([host, {"kind": 1, "name": "X-Name", "value": "DQo="}]),
                false,
            ),
            (
                json!([host, {"kind": 1, "name": "X-Name", "sensitive": 1}]),
                false,
            ),
            (json!([host, {"kind": 1}]), false),
            (
                json!([host, {"kind": 1, "name": "X-Name", "unknown": true}]),
                false,
            ),
            (json!(vec![host; 101]), false),
        ] {
            let template: ConnectHeaders = serde_json::from_value(template)?;
            assert_eq!(
                template
                    .into_headers(managed_auth)
                    .err()
                    .map(|error| error.kind),
                Some("invalid_connect_headers"),
            );
        }
        Ok(())
    }

    #[test]
    fn allows_literal_proxy_authorization_without_managed_credentials() -> Result<(), Failure> {
        let headers: ConnectHeaders = serde_json::from_str(
            r#"[
                {"kind":2,"name":"Host"},
                {"kind":1,"name":"Proxy-Authorization","value":"bWFya2Vy","sensitive":true}
            ]"#,
        )
        .map_err(|_| invalid())?;
        assert_eq!(
            headers.into_headers(false)?,
            [
                HttpConnectHeader::authority("Host"),
                HttpConnectHeader::field(
                    RequestHeader::new("Proxy-Authorization", b"marker").sensitive(),
                ),
            ]
        );
        Ok(())
    }
}
