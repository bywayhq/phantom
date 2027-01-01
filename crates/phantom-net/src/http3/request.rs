//! HTTP/3 request construction and field validation.

#[cfg(test)]
use bytes::Bytes;
use h3::ext::{
    OrderedHeaders, PriorityUpdate, Protocol, RequestPseudoHeader, RequestPseudoHeaderOrder,
};
use http::{
    HeaderMap, HeaderValue, Method, Request, Uri, Version,
    header::{
        CONNECTION, CONTENT_LENGTH, COOKIE, EXPECT, HOST, HeaderName, TE, TRAILER,
        TRANSFER_ENCODING, UPGRADE,
    },
    uri::{Authority, Scheme},
};
use phantom_profile::{
    Http3CookieCrumbs, Http3PriorityUpdate, Http3PseudoHeader, Http3RequestSettings,
};

use super::{Http3Error, Http3ErrorKind, OriginForm, RequestHeader};
use crate::request::{
    RequestBody, RequestBodyMetadata, is_continue_expectation, is_forbidden_trailer,
};

pub(super) const MAX_REQUEST_HEADERS: usize = 100;
pub(super) const MAX_REQUEST_HEADER_BYTES: usize = 32 * 1024;

pub(super) struct PreparedRequest {
    request: Request<()>,
    body: Option<RequestBody>,
    trailers: Option<PreparedTrailers>,
}

pub(super) struct PreparedTrailers {
    fields: HeaderMap,
    ordered: OrderedHeaders,
}

impl PreparedRequest {
    pub(super) fn method(&self) -> &Method {
        self.request.method()
    }

    pub(super) fn body_len(&self) -> Option<u64> {
        self.body
            .as_ref()
            .and_then(|body| body.metadata().exact_length())
    }

    pub(super) fn has_body(&self) -> bool {
        self.body.is_some()
    }

    /// Returns whether this request may travel as early data; see
    /// [`crate::request::is_replay_safe`].
    pub(super) fn is_replay_safe(&self) -> bool {
        crate::request::is_replay_safe(
            self.request.method(),
            self.body.is_some(),
            self.trailers.is_some(),
        )
    }

    pub(super) fn into_parts(self) -> (Request<()>, Option<RequestBody>, Option<PreparedTrailers>) {
        (self.request, self.body, self.trailers)
    }
}

impl PreparedTrailers {
    pub(super) fn into_parts(self) -> (HeaderMap, OrderedHeaders) {
        (self.fields, self.ordered)
    }
}

#[cfg(test)]
pub(super) fn prepare_get(
    request_settings: &Http3RequestSettings,
    authority: &str,
    target: OriginForm,
    headers: Vec<RequestHeader>,
) -> Result<Request<()>, Http3Error> {
    prepare_profiled_request(
        request_settings,
        Method::GET,
        authority,
        target,
        headers,
        None,
    )
    .map(|prepared| prepared.request)
}

#[cfg(test)]
pub(super) fn prepare_profiled_request(
    request_settings: &Http3RequestSettings,
    method: Method,
    authority: &str,
    target: OriginForm,
    headers: Vec<RequestHeader>,
    body: Option<Bytes>,
) -> Result<PreparedRequest, Http3Error> {
    prepare_profiled_request_body(
        request_settings,
        method,
        authority,
        target,
        headers,
        body.map(RequestBody::from_bytes),
    )
}

#[cfg(test)]
pub(super) fn prepare_profiled_request_body(
    request_settings: &Http3RequestSettings,
    method: Method,
    authority: &str,
    target: OriginForm,
    headers: Vec<RequestHeader>,
    body: Option<RequestBody>,
) -> Result<PreparedRequest, Http3Error> {
    prepare_profiled_request_body_with_trailers(
        request_settings,
        method,
        authority,
        target,
        headers,
        body,
        Vec::new(),
    )
}

pub(super) fn prepare_profiled_request_body_with_trailers(
    request_settings: &Http3RequestSettings,
    method: Method,
    authority: &str,
    target: OriginForm,
    headers: Vec<RequestHeader>,
    body: Option<RequestBody>,
    trailers: Vec<RequestHeader>,
) -> Result<PreparedRequest, Http3Error> {
    PreparedTrailers::validate_body_plan(body.as_ref(), &trailers)?;
    let request = prepare_profiled_request_head(
        request_settings,
        method,
        authority,
        target,
        headers,
        body.as_ref().map(RequestBody::metadata),
    )?;
    let trailers = PreparedTrailers::new(trailers)?;
    Ok(PreparedRequest {
        request,
        body,
        trailers,
    })
}

pub(super) fn validate_profiled_request_body(
    request_settings: &Http3RequestSettings,
    method: Method,
    authority: &str,
    target: OriginForm,
    headers: &[RequestHeader],
    metadata: Option<RequestBodyMetadata>,
) -> Result<(), Http3Error> {
    validate_profiled_request_body_with_trailers(
        request_settings,
        method,
        authority,
        target,
        headers,
        metadata,
        Vec::new(),
    )
}

pub(super) fn validate_profiled_request_body_with_trailers(
    request_settings: &Http3RequestSettings,
    method: Method,
    authority: &str,
    target: OriginForm,
    headers: &[RequestHeader],
    metadata: Option<RequestBodyMetadata>,
    trailers: Vec<RequestHeader>,
) -> Result<(), Http3Error> {
    if metadata.is_some_and(RequestBodyMetadata::has_trailers) {
        return Err(invalid(
            "body-produced HTTP/3 request trailers require source-aware validation",
        ));
    }
    validate_profiled_request_head(
        request_settings,
        method,
        authority,
        target,
        headers,
        metadata,
    )?;
    PreparedTrailers::new(trailers).map(drop)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_profiled_request_body_source_with_trailers(
    request_settings: &Http3RequestSettings,
    method: Method,
    authority: &str,
    target: OriginForm,
    headers: &[RequestHeader],
    body: Option<&RequestBody>,
    trailers: Vec<RequestHeader>,
) -> Result<(), Http3Error> {
    PreparedTrailers::validate_body_plan(body, &trailers)?;
    validate_profiled_request_head(
        request_settings,
        method,
        authority,
        target,
        headers,
        body.map(RequestBody::metadata),
    )?;
    PreparedTrailers::new(trailers).map(drop)
}

fn profiled_target(
    method: Method,
    authority: &str,
    target: OriginForm,
) -> Result<Request<()>, Http3Error> {
    if authority.as_bytes().contains(&b'@') {
        return Err(invalid("HTTP/3 request authority contains userinfo"));
    }
    let authority = authority
        .parse::<Authority>()
        .map_err(|_| invalid("HTTP/3 request authority is invalid"))?;
    let uri = Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(target.into_path_and_query())
        .build()
        .map_err(|_| invalid("HTTP/3 request URI is invalid"))?;
    let mut request = Request::new(());
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_3;
    Ok(request)
}

fn validate_profiled_request_head(
    request_settings: &Http3RequestSettings,
    method: Method,
    authority: &str,
    target: OriginForm,
    headers: &[RequestHeader],
    metadata: Option<RequestBodyMetadata>,
) -> Result<(), Http3Error> {
    let request = profiled_target(method, authority, target)?;
    // Only cookie splitting can expand the bounded field list beyond HeaderMap
    // capacity. In that case preflight must exercise the same map insertion.
    if request_settings.cookie_crumbs == Http3CookieCrumbs::Split
        && headers
            .iter()
            .any(|header| header.name() == COOKIE.as_str())
    {
        ValidatedHeaders::new(headers, metadata, request_settings.cookie_crumbs)?
            .populate(&mut HeaderMap::new())?;
    } else {
        validate_fields(headers, metadata, |_, _| {})?;
    }
    let order = pseudo_header_order(request_settings)?;
    validate_request_target(&request)?;
    validate_order(&order)
}

fn prepare_profiled_request_head(
    request_settings: &Http3RequestSettings,
    method: Method,
    authority: &str,
    target: OriginForm,
    headers: Vec<RequestHeader>,
    metadata: Option<RequestBodyMetadata>,
) -> Result<Request<()>, Http3Error> {
    let mut request = profiled_target(method, authority, target)?;
    let headers = ValidatedHeaders::new(&headers, metadata, request_settings.cookie_crumbs)?;

    headers.populate(request.headers_mut())?;
    if let Some(update) = priority_update(request_settings, &headers.ordered) {
        request.extensions_mut().insert(update);
    }
    request
        .extensions_mut()
        .insert(OrderedHeaders::new(headers.ordered));
    request
        .extensions_mut()
        .insert(pseudo_header_order(request_settings)?);
    // ValidatedHeaders checks supplied fields before cookies are split.
    validate_request_target(&request)?;
    // Both header views came from the same validated list without mutation.
    validate_pseudo_header_order(&request)?;
    Ok(request)
}

/// The `PRIORITY_UPDATE` frame for a request, when the profile sends one.
///
/// Reads the urgency and incremental flag of the request's only `priority`
/// field and writes them without `u` at the default urgency 3. neqo joins the
/// two with a comma (`Priority`'s `Display` in `neqo-http3/src/priority.rs`
/// at v0.36.0) and sends the frame after HEADERS. QUICHE serializes a
/// structured-field dictionary, with a comma and a space
/// (`SerializePriorityFieldValue`), and sends it when it sets the stream's
/// priority, before HEADERS. The default priority has no frame.
fn priority_update(
    request_settings: &Http3RequestSettings,
    headers: &[(HeaderName, HeaderValue)],
) -> Option<PriorityUpdate> {
    let (separator, before_headers): (&[u8], bool) = match request_settings.priority_update {
        Http3PriorityUpdate::InitialFromPriorityField => (b",", false),
        Http3PriorityUpdate::BeforeHeadersFromPriorityField => (b", ", true),
        // `Omit`, and any policy this backend does not implement.
        _ => return None,
    };
    let mut fields = headers
        .iter()
        .filter(|(name, _)| name.as_str() == "priority")
        .map(|(_, value)| value.as_bytes());
    let (field, None) = (fields.next()?, fields.next()) else {
        return None;
    };
    let (urgency, incremental) = match field {
        [b'u', b'=', urgency @ b'0'..=b'7'] => (*urgency, false),
        [b'u', b'=', urgency @ b'0'..=b'7', b',', b' ', b'i'] => (*urgency, true),
        b"i" => (b'3', true),
        _ => return None,
    };
    let value = match (urgency, incremental) {
        (b'3', false) => return None,
        (b'3', true) => b"i".to_vec(),
        (urgency, false) => vec![b'u', b'=', urgency],
        (urgency, true) => [&[b'u', b'=', urgency], separator, b"i"].concat(),
    };
    let update = PriorityUpdate::new(&value).ok()?;
    Some(if before_headers {
        update.before_headers()
    } else {
        update
    })
}

#[cfg(test)]
pub(super) fn prepare_request(
    request: Request<()>,
    body: Option<Bytes>,
) -> Result<PreparedRequest, Http3Error> {
    prepare_request_body(request, body.map(RequestBody::from_bytes))
}

#[cfg(test)]
pub(super) fn prepare_request_body(
    request: Request<()>,
    body: Option<RequestBody>,
) -> Result<PreparedRequest, Http3Error> {
    prepare_request_body_with_trailers(request, body, Vec::new())
}

#[cfg(test)]
pub(super) fn prepare_request_body_with_trailers(
    mut request: Request<()>,
    body: Option<RequestBody>,
    trailers: Vec<RequestHeader>,
) -> Result<PreparedRequest, Http3Error> {
    PreparedTrailers::validate_body_plan(body.as_ref(), &trailers)?;
    apply_content_length(&mut request, body.as_ref().map(RequestBody::metadata))?;
    validate_request_target(&request)?;
    validate_semantic_headers(request.headers())?;
    validate_ordered_headers(&request)?;
    validate_pseudo_header_order(&request)?;
    Ok(PreparedRequest {
        request,
        body,
        trailers: PreparedTrailers::new(trailers)?,
    })
}

#[cfg(test)]
fn apply_content_length(
    request: &mut Request<()>,
    metadata: Option<RequestBodyMetadata>,
) -> Result<(), Http3Error> {
    let values = request.headers().get_all(CONTENT_LENGTH);
    let mut values = values.iter();
    if let Some(value) = values.next() {
        if values.next().is_some() {
            return Err(invalid(
                "HTTP/3 request contains multiple content-length fields",
            ));
        }
        let body_len = exact_body_length(metadata)?;
        let expected = body_len.to_string();
        if value.as_bytes() != expected.as_bytes() {
            return Err(invalid(
                "HTTP/3 request content-length does not match the request body",
            ));
        }
        return Ok(());
    }
    let Some(body_len) = metadata.and_then(RequestBodyMetadata::exact_length) else {
        return Ok(());
    };
    if body_len == 0 {
        return Ok(());
    }

    let expected = body_len.to_string();
    let value = HeaderValue::from_bytes(expected.as_bytes())
        .map_err(|_| invalid("HTTP/3 request content-length is invalid"))?;
    request.headers_mut().append(CONTENT_LENGTH, value.clone());
    if let Some(mut ordered) = request.extensions_mut().remove::<OrderedHeaders>() {
        let mut fields = ordered.as_slice().to_vec();
        fields.push((CONTENT_LENGTH, value));
        ordered = OrderedHeaders::new(fields);
        request.extensions_mut().insert(ordered);
    }
    Ok(())
}

fn exact_body_length(metadata: Option<RequestBodyMetadata>) -> Result<u64, Http3Error> {
    match metadata {
        None => Ok(0),
        Some(metadata) => metadata.exact_length().ok_or_else(|| {
            invalid("HTTP/3 request content-length requires an exact request body length")
        }),
    }
}

fn validate_request_target(request: &Request<()>) -> Result<(), Http3Error> {
    let uri = request.uri();
    if uri.scheme() != Some(&Scheme::HTTPS) || uri.authority().is_none() {
        return Err(invalid("HTTP/3 requests require an absolute HTTPS URI"));
    }
    if uri
        .authority()
        .is_some_and(|authority| authority.as_str().contains('@'))
    {
        return Err(invalid("HTTP/3 request authority contains userinfo"));
    }
    if request.method() == Method::CONNECT
        || request.extensions().get::<h3::ext::Protocol>().is_some()
    {
        return Err(invalid(
            "HTTP/3 extension requests are not supported by the direct request path",
        ));
    }

    Ok(())
}

#[cfg(test)]
fn validate_semantic_headers(headers: &HeaderMap) -> Result<(), Http3Error> {
    if headers.len() > MAX_REQUEST_HEADERS {
        return Err(invalid("HTTP/3 request has too many headers"));
    }
    let mut bytes = 0usize;
    for (name, value) in headers {
        bytes = bytes
            .checked_add(name.as_str().len())
            .and_then(|size| size.checked_add(value.as_bytes().len()))
            .ok_or_else(|| invalid("HTTP/3 request headers are too large"))?;
        if bytes > MAX_REQUEST_HEADER_BYTES {
            return Err(invalid("HTTP/3 request headers are too large"));
        }

        validate_field(name, value)?;
    }
    Ok(())
}

fn validate_ordered_headers(request: &Request<()>) -> Result<(), Http3Error> {
    let Some(ordered) = request.extensions().get::<OrderedHeaders>() else {
        return Ok(());
    };
    let mut reconstructed = HeaderMap::new();
    for (name, value) in ordered.as_slice() {
        reconstructed
            .try_append(name, value.clone())
            .map_err(|_| invalid("HTTP/3 ordered headers exceed HeaderMap capacity"))?;
    }
    if !header_maps_agree(&reconstructed, request.headers()) {
        return Err(invalid(
            "HTTP/3 ordered headers disagree with semantic headers",
        ));
    }
    Ok(())
}

fn pseudo_header_order(
    settings: &Http3RequestSettings,
) -> Result<RequestPseudoHeaderOrder, Http3Error> {
    validate_request_settings(settings)?;
    translate_pseudo_header_order(&settings.pseudo_header_order)
}

fn extended_connect_pseudo_header_order(
    settings: &Http3RequestSettings,
) -> Result<RequestPseudoHeaderOrder, Http3Error> {
    validate_request_settings(settings)?;
    let order = settings
        .extended_connect_pseudo_header_order
        .as_deref()
        .ok_or_else(|| {
            Http3Error::without_source(
                Http3ErrorKind::Configuration,
                "HTTP/3 profile has no extended CONNECT pseudo-header order",
            )
        })?;
    translate_pseudo_header_order(order)
}

fn validate_request_settings(settings: &Http3RequestSettings) -> Result<(), Http3Error> {
    settings.validate().map_err(|error| {
        Http3Error::with_source(
            Http3ErrorKind::Configuration,
            "HTTP/3 request profile settings are invalid",
            error,
        )
    })
}

fn translate_pseudo_header_order(
    headers: &[Http3PseudoHeader],
) -> Result<RequestPseudoHeaderOrder, Http3Error> {
    let mut order = Vec::with_capacity(headers.len());
    for header in headers {
        order.push(match header {
            Http3PseudoHeader::Method => RequestPseudoHeader::Method,
            Http3PseudoHeader::Authority => RequestPseudoHeader::Authority,
            Http3PseudoHeader::Scheme => RequestPseudoHeader::Scheme,
            Http3PseudoHeader::Path => RequestPseudoHeader::Path,
            Http3PseudoHeader::Protocol => RequestPseudoHeader::Protocol,
            _ => {
                return Err(Http3Error::without_source(
                    Http3ErrorKind::Configuration,
                    "HTTP/3 profile contains an unsupported pseudo-header",
                ));
            }
        });
    }
    Ok(RequestPseudoHeaderOrder::new(order))
}

/// Builds an RFC 9220 extended CONNECT request head.
///
/// The request carries `:protocol`, `:scheme`, `:authority`, and `:path` in
/// the profile's extended CONNECT order and has no request content.
pub(super) fn prepare_extended_connect(
    request_settings: &Http3RequestSettings,
    protocol: Protocol,
    authority: &str,
    target: OriginForm,
    headers: Vec<RequestHeader>,
) -> Result<Request<()>, Http3Error> {
    let pseudo_order = extended_connect_pseudo_header_order(request_settings)?;
    if authority.as_bytes().contains(&b'@') {
        return Err(invalid("HTTP/3 request authority contains userinfo"));
    }
    if headers
        .iter()
        .any(|header| header.name().eq_ignore_ascii_case(CONTENT_LENGTH.as_str()))
    {
        return Err(invalid(
            "HTTP/3 extended CONNECT requests must not declare content-length",
        ));
    }
    let authority = authority
        .parse::<Authority>()
        .map_err(|_| invalid("HTTP/3 request authority is invalid"))?;
    let uri = Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(target.into_path_and_query())
        .build()
        .map_err(|_| invalid("HTTP/3 request URI is invalid"))?;
    let headers = ValidatedHeaders::new(&headers, None, request_settings.cookie_crumbs)?;

    let mut request = Request::new(());
    *request.method_mut() = Method::CONNECT;
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_3;
    headers.populate(request.headers_mut())?;
    request
        .extensions_mut()
        .insert(OrderedHeaders::new(headers.ordered));
    request.extensions_mut().insert(protocol);
    request.extensions_mut().insert(pseudo_order);
    validate_ordered_headers(&request)?;
    Ok(request)
}

/// Prepares one RFC 9298 section 3.4 CONNECT-UDP request.
///
/// The request is an extended CONNECT with `:protocol connect-udp` and the
/// expanded template path. A generated `capsule-protocol: ?1` field precedes
/// the caller's ordered fields (RFC 9297 section 3.4 recommends it; RFC 9298
/// figure 5 shows it). A caller-supplied `capsule-protocol` is rejected so the
/// field appears exactly once.
pub(super) fn prepare_connect_udp(
    request_settings: &Http3RequestSettings,
    authority: &str,
    target: OriginForm,
    headers: Vec<RequestHeader>,
) -> Result<Request<()>, Http3Error> {
    if headers
        .iter()
        .any(|header| header.name().eq_ignore_ascii_case(CAPSULE_PROTOCOL))
    {
        return Err(invalid(
            "CONNECT-UDP fields must not repeat the generated capsule-protocol field",
        ));
    }
    let mut fields = Vec::with_capacity(headers.len() + 1);
    fields.push(RequestHeader::new(CAPSULE_PROTOCOL, "?1"));
    fields.extend(headers);
    prepare_extended_connect(
        request_settings,
        Protocol::CONNECT_UDP,
        authority,
        target,
        fields,
    )
}

const CAPSULE_PROTOCOL: &str = "capsule-protocol";

fn validate_pseudo_header_order(request: &Request<()>) -> Result<(), Http3Error> {
    let Some(order) = request.extensions().get::<RequestPseudoHeaderOrder>() else {
        return Ok(());
    };
    validate_order(order)
}

fn validate_order(order: &RequestPseudoHeaderOrder) -> Result<(), Http3Error> {
    let expected = [
        RequestPseudoHeader::Method,
        RequestPseudoHeader::Authority,
        RequestPseudoHeader::Scheme,
        RequestPseudoHeader::Path,
    ];
    if order.as_slice().len() != expected.len()
        || expected.iter().any(|header| {
            order
                .as_slice()
                .iter()
                .filter(|item| *item == header)
                .count()
                != 1
        })
    {
        return Err(invalid("HTTP/3 request pseudo-header order is invalid"));
    }
    Ok(())
}

fn header_maps_agree(left: &HeaderMap, right: &HeaderMap) -> bool {
    left.len() == right.len()
        && right.keys().all(|name| {
            left.get_all(name)
                .iter()
                .map(|value| (value.as_bytes(), value.is_sensitive()))
                .eq(right
                    .get_all(name)
                    .iter()
                    .map(|value| (value.as_bytes(), value.is_sensitive())))
        })
}

/// Count fields before cookie splitting, including generated framing fields.
fn validate_fields(
    headers: &[RequestHeader],
    metadata: Option<RequestBodyMetadata>,
    mut emit: impl FnMut(HeaderName, HeaderValue),
) -> Result<(), Http3Error> {
    let mut length = None;
    let mut expect = None;
    let mut lengths = headers
        .iter()
        .filter(|header| header.name().eq_ignore_ascii_case(CONTENT_LENGTH.as_str()));
    if let Some(header) = lengths.next() {
        if lengths.next().is_some() {
            return Err(invalid(
                "HTTP/3 request contains multiple content-length fields",
            ));
        }
        let body_len = exact_body_length(metadata)?;
        let expected = body_len.to_string();
        if header.value() != expected.as_bytes() {
            return Err(invalid(
                "HTTP/3 request content-length does not match the request body",
            ));
        }
    } else if let Some(body_len) = metadata.and_then(RequestBodyMetadata::exact_length)
        && body_len != 0
    {
        length = Some(RequestHeader::new("content-length", body_len.to_string()));
    }
    if metadata
        .and_then(RequestBodyMetadata::continue_wait)
        .is_some()
    {
        // A caller's own field takes the expectation's place; it must
        // say what the request then does.
        let mut expectations = headers
            .iter()
            .filter(|header| header.name().eq_ignore_ascii_case(EXPECT.as_str()));
        match (expectations.next(), expectations.next()) {
            (None, _) => expect = Some(RequestHeader::new("expect", "100-continue")),
            (Some(header), None) if is_continue_expectation(header.value()) => {}
            _ => return Err(invalid("HTTP/3 request expect field is not 100-continue")),
        }
    }
    if headers.len() + usize::from(length.is_some()) + usize::from(expect.is_some())
        > MAX_REQUEST_HEADERS
    {
        return Err(invalid("HTTP/3 request has too many headers"));
    }

    let mut total_bytes = 0usize;
    for header in headers.iter().chain(length.iter()).chain(expect.iter()) {
        total_bytes = total_bytes
            .checked_add(header.name().len())
            .and_then(|size| size.checked_add(header.value().len()))
            .ok_or_else(|| invalid("HTTP/3 request headers are too large"))?;
        if total_bytes > MAX_REQUEST_HEADER_BYTES {
            return Err(invalid("HTTP/3 request headers are too large"));
        }
        let name = HeaderName::from_lowercase(header.name().as_bytes()).map_err(|_| {
            if header.name().bytes().any(|byte| byte.is_ascii_uppercase()) {
                invalid("HTTP/3 request header names must be lowercase")
            } else {
                invalid("HTTP/3 request header name is invalid")
            }
        })?;
        let mut value = HeaderValue::from_maybe_shared(header.shared_value())
            .map_err(|_| invalid("HTTP/3 request header value is invalid"))?;
        value.set_sensitive(header.is_sensitive());
        validate_field(&name, &value)?;
        emit(name, value);
    }
    Ok(())
}

struct ValidatedHeaders {
    ordered: Vec<(HeaderName, HeaderValue)>,
}

impl ValidatedHeaders {
    fn new(
        headers: &[RequestHeader],
        metadata: Option<RequestBodyMetadata>,
        cookie_crumbs: Http3CookieCrumbs,
    ) -> Result<Self, Http3Error> {
        let mut ordered = Vec::with_capacity(headers.len().min(MAX_REQUEST_HEADERS));
        validate_fields(headers, metadata, |name, value| {
            if name == COOKIE && cookie_crumbs == Http3CookieCrumbs::Split {
                // Crumbs are not marked sensitive, because the QPACK encoder
                // sends a sensitive field as a never-indexed literal. Their
                // `Debug` output therefore shows the value; this request never
                // leaves the crate and Phantom does not log field values.
                //
                // A slice of a valid field value is itself a valid value, so
                // every crumb converts. Should one not, the field is sent once,
                // whole, as the HTTP/2 encoder does.
                let crumbs = cookie_crumbs_of(value.as_bytes())
                    .into_iter()
                    .map(|crumb| HeaderValue::from_bytes(crumb).ok())
                    .collect::<Option<Vec<_>>>();
                debug_assert!(crumbs.is_some(), "a cookie crumb was not a valid value");
                match crumbs {
                    Some(crumbs) => {
                        ordered.extend(crumbs.into_iter().map(|crumb| (name.clone(), crumb)));
                    }
                    None => ordered.push((name, value)),
                }
            } else {
                ordered.push((name, value));
            }
        })?;
        Ok(Self { ordered })
    }

    fn populate(&self, target: &mut HeaderMap) -> Result<(), Http3Error> {
        target
            .try_reserve(self.ordered.len())
            .map_err(|_| invalid("HTTP/3 request headers exceed HeaderMap capacity"))?;
        for (name, value) in &self.ordered {
            target
                .try_append(name, value.clone())
                .map_err(|_| invalid("HTTP/3 request headers exceed HeaderMap capacity"))?;
        }
        Ok(())
    }
}

/// Splits one `cookie` value at every `;`, skipping one space after each,
/// as Chromium's QPACK `ValueSplittingHeaderList` does.
fn cookie_crumbs_of(value: &[u8]) -> Vec<&[u8]> {
    let mut crumbs = Vec::new();
    let mut rest = value;
    while let Some(end) = rest.iter().position(|byte| *byte == b';') {
        crumbs.push(&rest[..end]);
        rest = &rest[end + 1..];
        if rest.first() == Some(&b' ') {
            rest = &rest[1..];
        }
    }
    crumbs.push(rest);
    crumbs
}

impl PreparedTrailers {
    pub(super) fn new(trailers: Vec<RequestHeader>) -> Result<Option<Self>, Http3Error> {
        if trailers.is_empty() {
            return Ok(None);
        }
        if trailers.len() > MAX_REQUEST_HEADERS {
            return Err(invalid("HTTP/3 request has too many trailer fields"));
        }

        let mut total_bytes = 0usize;
        let mut fields = HeaderMap::with_capacity(trailers.len());
        let mut ordered = Vec::with_capacity(trailers.len());
        for mut trailer in trailers {
            total_bytes = total_bytes
                .checked_add(trailer.name().len())
                .and_then(|size| size.checked_add(trailer.value().len()))
                .ok_or_else(|| invalid("HTTP/3 request trailers are too large"))?;
            if total_bytes > MAX_REQUEST_HEADER_BYTES {
                return Err(invalid("HTTP/3 request trailers are too large"));
            }
            if !trailer
                .name()
                .bytes()
                .all(|byte| !byte.is_ascii_uppercase())
            {
                return Err(invalid("HTTP/3 request trailer names must be lowercase"));
            }
            let name = HeaderName::from_bytes(trailer.name().as_bytes())
                .map_err(|_| invalid("HTTP/3 request trailer name is invalid"))?;
            let mut value = HeaderValue::from_maybe_shared(trailer.take_value())
                .map_err(|_| invalid("HTTP/3 request trailer value is invalid"))?;
            value.set_sensitive(trailer.is_sensitive());
            if is_forbidden_trailer(&name) {
                return Err(invalid("HTTP/3 request contains a forbidden trailer field"));
            }
            fields
                .try_append(&name, value.clone())
                .map_err(|_| invalid("HTTP/3 request trailers exceed HeaderMap capacity"))?;
            ordered.push((name, value));
        }
        Ok(Some(Self {
            fields,
            ordered: OrderedHeaders::new(ordered),
        }))
    }

    fn validate_body_plan(
        body: Option<&RequestBody>,
        static_trailers: &[RequestHeader],
    ) -> Result<(), Http3Error> {
        let Some(body) = body.filter(|body| !body.trailer_names().is_empty()) else {
            return Ok(());
        };
        if !static_trailers.is_empty() {
            return Err(invalid(
                "static and streaming-body-produced HTTP/3 request trailers cannot be combined",
            ));
        }
        Self::new(
            body.trailer_names()
                .iter()
                .map(|name| RequestHeader::new(name.name(), []))
                .collect(),
        )
        .map(drop)
    }
}

fn validate_field(name: &HeaderName, value: &HeaderValue) -> Result<(), Http3Error> {
    if name == TE {
        if value.as_bytes() != b"trailers" {
            return Err(invalid("HTTP/3 TE header must contain only `trailers`"));
        }
    } else if name == HOST
        || name == CONNECTION
        || name == TRANSFER_ENCODING
        || name == UPGRADE
        || name == TRAILER
        || name.as_str() == "keep-alive"
        || name.as_str() == "proxy-connection"
    {
        return Err(invalid("HTTP/3 request contains a forbidden header"));
    }
    Ok(())
}

const fn invalid(message: &'static str) -> Http3Error {
    Http3Error::without_source(Http3ErrorKind::Request, message)
}
