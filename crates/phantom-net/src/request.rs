//! Request syntax shared by HTTP protocol implementations.

use std::{
    error::Error as StdError,
    fmt,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{
    HeaderMap, Method, Uri,
    header::{
        AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, HOST, HeaderName, MAX_FORWARDS, PROXY_AUTHORIZATION, SET_COOKIE, TE, TRAILER,
        TRANSFER_ENCODING, UPGRADE,
    },
    uri::{Authority, PathAndQuery},
};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt as _, combinators::UnsyncBoxBody};

use crate::authorization::{self, InvalidAuthorization, MAX_AUTHORIZATION_VALUE_BYTES};

type BoxError = Box<dyn StdError + Send + Sync>;

mod continue_gate;

use continue_gate::ContinueGate;
pub(crate) use continue_gate::ContinueSignal;

const MAX_REQUEST_TRAILERS: usize = 100;
const MAX_REQUEST_TRAILER_BYTES: usize = 32 * 1024;

/// Stable category of a caller-provided request-body failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum RequestBodyErrorKind {
    /// The caller-provided body returned an error.
    Source,
    /// The body emitted a byte count different from its exact size hint.
    LengthMismatch,
    /// The body emitted trailers, which this request slice does not support.
    TrailersUnsupported,
    /// The body ended without the declared trailer frame.
    TrailersMissing,
    /// The body-produced trailer names or multiplicities did not match their declaration.
    TrailersMismatch,
    /// The body-produced trailer block exceeded the supported field or byte limit.
    TrailersTooLarge,
}

/// Error produced while pulling a caller-provided request body.
#[doc(hidden)]
pub struct RequestBodyError {
    kind: RequestBodyErrorKind,
    source: Option<BoxError>,
}

impl RequestBodyError {
    fn source(error: impl StdError + Send + Sync + 'static) -> Self {
        Self {
            kind: RequestBodyErrorKind::Source,
            source: Some(Box::new(error)),
        }
    }

    fn length_mismatch() -> Self {
        Self {
            kind: RequestBodyErrorKind::LengthMismatch,
            source: None,
        }
    }

    fn trailers_unsupported() -> Self {
        Self {
            kind: RequestBodyErrorKind::TrailersUnsupported,
            source: None,
        }
    }

    fn trailers_missing() -> Self {
        Self {
            kind: RequestBodyErrorKind::TrailersMissing,
            source: None,
        }
    }

    fn trailers_mismatch() -> Self {
        Self {
            kind: RequestBodyErrorKind::TrailersMismatch,
            source: None,
        }
    }

    fn trailers_too_large() -> Self {
        Self {
            kind: RequestBodyErrorKind::TrailersTooLarge,
            source: None,
        }
    }

    /// Returns the stable failure category.
    #[must_use]
    pub const fn kind(&self) -> RequestBodyErrorKind {
        self.kind
    }
}

impl fmt::Debug for RequestBodyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestBodyError")
            .field("kind", &self.kind)
            .field("has_source", &self.source.is_some())
            .finish()
    }
}

impl fmt::Display for RequestBodyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            RequestBodyErrorKind::Source => formatter.write_str("request body source failed"),
            RequestBodyErrorKind::LengthMismatch => {
                formatter.write_str("request body length did not match its exact size hint")
            }
            RequestBodyErrorKind::TrailersUnsupported => {
                formatter.write_str("request trailers are not supported")
            }
            RequestBodyErrorKind::TrailersMissing => {
                formatter.write_str("request body ended without its declared trailers")
            }
            RequestBodyErrorKind::TrailersMismatch => {
                formatter.write_str("request body trailers did not match their declaration")
            }
            RequestBodyErrorKind::TrailersTooLarge => {
                formatter.write_str("request body trailers exceeded the supported limit")
            }
        }
    }
}

impl StdError for RequestBodyError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn StdError + 'static))
    }
}

/// Framing metadata captured before a request body is polled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct RequestBodyMetadata {
    exact_length: Option<u64>,
    has_trailers: bool,
    continue_wait: Option<Duration>,
}

impl RequestBodyMetadata {
    /// Returns the body's exact byte length when its initial size hint supplied one.
    #[must_use]
    pub const fn exact_length(self) -> Option<u64> {
        self.exact_length
    }

    /// Returns whether the body declared a terminal trailer frame.
    #[must_use]
    pub const fn has_trailers(self) -> bool {
        self.has_trailers
    }

    /// Returns how long the request waits for `100 Continue` before it
    /// sends the body, when it sends `Expect: 100-continue`.
    ///
    /// It is `None` without [`RequestBody::expect_continue`], and for a body
    /// whose exact length is zero, which never carries the expectation.
    #[must_use]
    pub const fn continue_wait(self) -> Option<Duration> {
        self.continue_wait
    }
}

/// One declared request-trailer name retaining its exact wire spelling.
///
/// Construction is intentionally infallible. The selected transport validates
/// the complete ordered name plan before network I/O or body polling.
#[derive(Clone, Eq, PartialEq)]
pub struct RequestTrailerName {
    name: Box<str>,
}

impl RequestTrailerName {
    /// Creates a trailer name to be validated when the request is sent.
    #[must_use]
    pub fn new(name: impl Into<Box<str>>) -> Self {
        Self { name: name.into() }
    }

    /// Returns the exact field-name spelling that will be written.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for RequestTrailerName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestTrailerName")
            .field("name", &self.name)
            .finish()
    }
}

/// One pull-driven request body consumed by exactly one transport attempt.
///
/// The body retains at most the frame currently returned by its source. Exact
/// size hints are enforced while frames are pulled. A body constructed with an
/// ordered trailer-name plan accepts exactly one terminal trailer frame and
/// reconstructs its values in the declared cross-name order.
///
/// # Examples
///
/// ```
/// use bytes::Bytes;
/// use phantom_net::request::RequestBody;
///
/// let body: RequestBody = Bytes::from_static(b"upload").into();
/// assert_eq!(body.metadata().exact_length(), Some(6));
/// ```
#[must_use]
#[doc(hidden)]
pub struct RequestBody {
    inner: UnsyncBoxBody<Bytes, RequestBodyError>,
    exact_length: Option<u64>,
    trailer_names: Vec<RequestTrailerName>,
    ordered_trailers: Option<Vec<RequestHeader>>,
    emitted: u64,
    finished: bool,
    continue_wait: Option<Duration>,
    gate: Option<ContinueGate>,
    transfer: Option<Box<crate::transfer::TransferStream>>,
}

impl RequestBody {
    /// Erases a caller-provided pull body for one request attempt.
    ///
    /// Trailer frames fail with [`RequestBodyErrorKind::TrailersUnsupported`].
    /// Use [`Self::streaming_with_trailers`] to declare body-produced trailers.
    pub fn streaming<B>(body: B) -> Self
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: StdError + Send + Sync + 'static,
    {
        let exact_length = body.size_hint().exact();
        Self {
            inner: body.map_err(RequestBodyError::source).boxed_unsync(),
            exact_length,
            trailer_names: Vec::new(),
            ordered_trailers: None,
            emitted: 0,
            finished: false,
            continue_wait: None,
            gate: None,
            transfer: None,
        }
    }

    /// Erases a caller-provided pull body with one declared terminal trailer frame.
    ///
    /// A nonempty `trailer_names` list is the exact wire order, including duplicate positions.
    /// HTTP/1 may preserve mixed-case spelling; HTTP/2 and HTTP/3 require
    /// lowercase names. The body-produced trailer map must contain exactly the
    /// declared normalized names and multiplicities. An empty list does not
    /// enable trailer frames.
    pub fn streaming_with_trailers<B>(body: B, trailer_names: Vec<RequestTrailerName>) -> Self
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: StdError + Send + Sync + 'static,
    {
        let mut body = Self::streaming(body);
        body.trailer_names = trailer_names;
        body
    }

    /// Wraps one complete replayable byte body for a transport attempt.
    pub fn from_bytes(body: Bytes) -> Self {
        Self::streaming(http_body_util::Full::new(body))
    }

    /// Sends `Expect: 100-continue` with this body and holds the body until
    /// the server answers `100 Continue` or `wait` has passed since the
    /// request head was written (RFC 9110, section 10.1.1).
    ///
    /// When a final response arrives while the body still waits, the body is
    /// not sent: an HTTP/2 or HTTP/3 stream is then cancelled once the
    /// response is read, and an HTTP/1.1 connection is closed. A body whose
    /// exact length is zero carries no expectation and is sent at once. A
    /// `wait` too long for the clock to represent has no end of its own, so
    /// only the server's answer ends it.
    ///
    /// The generated field follows every other field. A request field named
    /// `Expect` takes its place instead and must be the only one, with the
    /// value `100-continue`; otherwise preparing the request fails with an
    /// invalid-header error before any I/O, on every protocol.
    pub fn expect_continue(mut self, wait: Duration) -> Self {
        self.continue_wait = Some(wait);
        self
    }

    /// Returns framing metadata without polling the body.
    #[must_use]
    pub fn metadata(&self) -> RequestBodyMetadata {
        RequestBodyMetadata {
            exact_length: self.exact_length,
            has_trailers: !self.trailer_names.is_empty(),
            continue_wait: self.continue_wait.filter(|_| self.exact_length != Some(0)),
        }
    }

    /// Applies a shared body transfer control without changing framing.
    /// An already controlled body keeps its existing control and buffered data.
    #[doc(hidden)]
    pub fn with_transfer_control(mut self, control: crate::TransferControl) -> Self {
        // Restored, unpolled attempts can already carry the same control. Keep
        // that stream so no pending data or reservation can be discarded.
        if self.transfer.is_none() {
            self.transfer = Some(Box::new(crate::transfer::TransferStream::new(
                control,
                crate::TransferDirection::Upload,
            )));
        }
        self
    }

    /// Arms the wait for `100 Continue` for this attempt, when the body
    /// sends the expectation, and returns the connection's side of it.
    pub(crate) fn arm_continue(&mut self) -> Option<ContinueSignal> {
        let wait = self.metadata().continue_wait()?;
        let (gate, signal) = ContinueGate::new(wait);
        self.gate = Some(gate);
        Some(signal)
    }

    pub(crate) fn trailer_names(&self) -> &[RequestTrailerName] {
        &self.trailer_names
    }

    pub(crate) fn take_ordered_trailers(&mut self) -> Option<Vec<RequestHeader>> {
        self.ordered_trailers.take()
    }
}

impl From<Bytes> for RequestBody {
    fn from(body: Bytes) -> Self {
        Self::from_bytes(body)
    }
}

impl fmt::Debug for RequestBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestBody")
            .field("exact_length", &self.exact_length)
            .field("trailer_name_count", &self.trailer_names.len())
            .field("has_ordered_trailers", &self.ordered_trailers.is_some())
            .field("emitted", &self.emitted)
            .field("finished", &self.finished)
            .field("continue_wait", &self.continue_wait)
            .finish_non_exhaustive()
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = RequestBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        if let Some(gate) = &mut self.gate {
            if gate.poll_release(context).is_pending() {
                return Poll::Pending;
            }
            self.gate = None;
        }
        let mut transfer = self.transfer.take();
        let frame = match transfer.as_mut() {
            Some(transfer) => transfer.poll_frame(
                context,
                |cx| Pin::new(&mut self.inner).poll_frame(cx),
                RequestBodyError::source,
            ),
            None => Pin::new(&mut self.inner).poll_frame(context),
        };
        self.transfer = transfer;
        match frame {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(error))) => {
                self.finished = true;
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => {
                    let Some(emitted) = self.emitted.checked_add(data.len() as u64) else {
                        self.finished = true;
                        return Poll::Ready(Some(Err(RequestBodyError::length_mismatch())));
                    };
                    if self.exact_length.is_some_and(|expected| emitted > expected) {
                        self.finished = true;
                        return Poll::Ready(Some(Err(RequestBodyError::length_mismatch())));
                    }
                    self.emitted = emitted;
                    if let Some(transfer) = &self.transfer {
                        transfer.record_upload(data.len());
                    }
                    Poll::Ready(Some(Ok(Frame::data(data))))
                }
                Err(frame) => {
                    self.finished = true;
                    if self.trailer_names.is_empty() {
                        return Poll::Ready(Some(Err(RequestBodyError::trailers_unsupported())));
                    }
                    if self
                        .exact_length
                        .is_some_and(|expected| self.emitted != expected)
                    {
                        return Poll::Ready(Some(Err(RequestBodyError::length_mismatch())));
                    }
                    let Ok(trailers) = frame.into_trailers() else {
                        return Poll::Ready(Some(Err(RequestBodyError::trailers_mismatch())));
                    };
                    match order_body_trailers(&self.trailer_names, &trailers) {
                        Ok(ordered) => {
                            self.ordered_trailers = Some(ordered);
                            Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                        }
                        Err(error) => Poll::Ready(Some(Err(error))),
                    }
                }
            },
            Poll::Ready(None) => {
                self.finished = true;
                if self
                    .exact_length
                    .is_some_and(|expected| self.emitted != expected)
                {
                    Poll::Ready(Some(Err(RequestBodyError::length_mismatch())))
                } else if !self.trailer_names.is_empty() {
                    Poll::Ready(Some(Err(RequestBodyError::trailers_missing())))
                } else {
                    Poll::Ready(None)
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished
            || (self.trailer_names.is_empty()
                && self.inner.is_end_stream()
                && self
                    .transfer
                    .as_ref()
                    .is_none_or(|transfer| transfer.buffered_len() == 0)
                && self
                    .exact_length
                    .is_none_or(|expected| self.emitted == expected))
    }

    fn size_hint(&self) -> SizeHint {
        match self.exact_length {
            Some(expected) => SizeHint::with_exact(expected.saturating_sub(self.emitted)),
            None => {
                let mut hint = self.inner.size_hint();
                let buffered =
                    self.transfer
                        .as_ref()
                        .map_or(0, |transfer| transfer.buffered_len()) as u64;
                if let Some(upper) = hint.upper() {
                    hint.set_upper(upper.saturating_add(buffered));
                }
                hint.set_lower(hint.lower().saturating_add(buffered));
                hint
            }
        }
    }
}

/// Returns whether an `Expect` field value is `100-continue`, the only
/// expectation RFC 9110, section 10.1.1, defines.
pub(crate) fn is_continue_expectation(value: &[u8]) -> bool {
    value.trim_ascii().eq_ignore_ascii_case(b"100-continue")
}

pub(crate) fn is_forbidden_trailer(name: &HeaderName) -> bool {
    matches!(
        *name,
        AUTHORIZATION
            | CACHE_CONTROL
            | CONNECTION
            | CONTENT_ENCODING
            | CONTENT_LENGTH
            | CONTENT_RANGE
            | CONTENT_TYPE
            | HOST
            | MAX_FORWARDS
            | PROXY_AUTHORIZATION
            | SET_COOKIE
            | TE
            | TRAILER
            | TRANSFER_ENCODING
            | UPGRADE
    ) || matches!(name.as_str(), "keep-alive" | "proxy-connection")
}

fn order_body_trailers(
    plan: &[RequestTrailerName],
    trailers: &HeaderMap,
) -> Result<Vec<RequestHeader>, RequestBodyError> {
    if plan.len() > MAX_REQUEST_TRAILERS {
        return Err(RequestBodyError::trailers_too_large());
    }
    if trailers.len() != plan.len() {
        return Err(RequestBodyError::trailers_mismatch());
    }

    let mut total_bytes = 0usize;
    let mut ordered = Vec::with_capacity(plan.len());
    for (index, planned) in plan.iter().enumerate() {
        let name = HeaderName::from_bytes(planned.name().as_bytes())
            .map_err(|_| RequestBodyError::trailers_mismatch())?;
        let occurrence = plan[..index]
            .iter()
            .filter(|earlier| earlier.name().eq_ignore_ascii_case(name.as_str()))
            .count();
        let value = trailers
            .get_all(&name)
            .iter()
            .nth(occurrence)
            .ok_or_else(RequestBodyError::trailers_mismatch)?;
        total_bytes = total_bytes
            .checked_add(planned.name().len())
            .and_then(|size| size.checked_add(value.len()))
            .ok_or_else(RequestBodyError::trailers_too_large)?;
        if total_bytes > MAX_REQUEST_TRAILER_BYTES {
            return Err(RequestBodyError::trailers_too_large());
        }
        let header = RequestHeader::new(planned.name().to_owned(), value.as_bytes());
        ordered.push(if value.is_sensitive() {
            header.sensitive()
        } else {
            header
        });
    }
    Ok(ordered)
}

/// An HTTP absolute-form request target such as `http://example.test/search?q=rust`.
///
/// HTTP forward proxies receive this form instead of the origin-form used by
/// direct and tunneled requests.
#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct AbsoluteForm {
    uri: Uri,
    authority: Authority,
}

impl AbsoluteForm {
    /// Parses an HTTP or HTTPS absolute-form request target.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAbsoluteForm`] for invalid URI syntax, a non-HTTP scheme,
    /// missing authority or path, user information, or a fragment.
    pub fn parse(value: &str) -> Result<Self, InvalidAbsoluteForm> {
        if value.contains('#') {
            return Err(InvalidAbsoluteForm);
        }
        value
            .parse::<Uri>()
            .map_err(|_| InvalidAbsoluteForm)
            .and_then(Self::from_uri)
    }

    /// Validates an already-parsed HTTP URI as absolute-form.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAbsoluteForm`] for a non-HTTP scheme, missing authority
    /// or path, user information, or a fragment in the path.
    pub fn from_uri(uri: Uri) -> Result<Self, InvalidAbsoluteForm> {
        if !matches!(uri.scheme_str(), Some("http" | "https"))
            || uri
                .path_and_query()
                .is_none_or(|target| target.as_str().contains('#'))
        {
            return Err(InvalidAbsoluteForm);
        }
        let authority = uri.authority().cloned().ok_or(InvalidAbsoluteForm)?;
        if authority.as_str().as_bytes().contains(&b'@') {
            return Err(InvalidAbsoluteForm);
        }
        Ok(Self { uri, authority })
    }

    pub(crate) fn authority(&self) -> &str {
        self.authority.as_str()
    }

    /// Returns the encoded request target used on the HTTP/1.1 request line.
    #[must_use]
    pub fn encoded(&self) -> String {
        self.uri.to_string()
    }

    pub(crate) fn into_uri(self) -> Uri {
        self.uri
    }
}

/// Error returned when a request target is not valid HTTP absolute-form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct InvalidAbsoluteForm;

impl fmt::Display for InvalidAbsoluteForm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "request target must be HTTP absolute-form with an http or https scheme and authority",
        )
    }
}

impl StdError for InvalidAbsoluteForm {}

/// An HTTP origin-form request target such as `/search?q=rust`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct OriginForm(PathAndQuery);

impl OriginForm {
    /// Returns the encoded path and query used on the wire.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Shares the encoded path and query of a parsed HTTP URI.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidOriginForm`] if the target is absent or does not start with `/`.
    pub fn from_uri(uri: &Uri) -> Result<Self, InvalidOriginForm> {
        let target = uri.path_and_query().ok_or(InvalidOriginForm)?;
        if !target.as_str().starts_with('/') {
            return Err(InvalidOriginForm);
        }
        Ok(Self(target.clone()))
    }

    /// Parses an origin-form request target.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidOriginForm`] unless the value is a valid path and optional
    /// query beginning with `/`, without a scheme, authority, or fragment.
    pub fn parse(value: &str) -> Result<Self, InvalidOriginForm> {
        let uri = value.parse::<Uri>().map_err(|_| InvalidOriginForm)?;
        let is_origin_form = value.starts_with('/')
            && uri.scheme().is_none()
            && uri.authority().is_none()
            && uri
                .path_and_query()
                .is_some_and(|path_and_query| path_and_query.as_str() == value);

        if !is_origin_form {
            return Err(InvalidOriginForm);
        }

        match uri.into_parts().path_and_query {
            Some(path_and_query) => Ok(Self(path_and_query)),
            None => Err(InvalidOriginForm),
        }
    }

    pub(crate) fn into_uri(self) -> Uri {
        self.0.into()
    }

    pub(crate) fn into_path_and_query(self) -> PathAndQuery {
        self.0
    }
}

/// Error returned when a request target is not valid HTTP origin-form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct InvalidOriginForm;

impl fmt::Display for InvalidOriginForm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "request target must be HTTP origin-form beginning with `/` and contain no authority or fragment",
        )
    }
}

impl StdError for InvalidOriginForm {}

/// A request header retaining caller-supplied spelling, value, and position.
///
/// Each protocol validates this representation against its own wire rules.
/// HTTP/1 preserves the supplied field-name spelling; HTTP/2 and HTTP/3 require
/// lowercase field names while preserving field order and duplicate positions.
#[derive(Clone, Eq, PartialEq)]
pub struct RequestHeader {
    name: Arc<str>,
    value: Bytes,
    sensitive: bool,
}

impl<N: Into<Box<str>>, V: AsRef<[u8]>> From<(N, V)> for RequestHeader {
    /// Creates a field from a `(name, value)` pair, as [`RequestHeader::new`].
    fn from((name, value): (N, V)) -> Self {
        Self::new(name, value)
    }
}

impl RequestHeader {
    /// Creates a lowercase, sensitive `authorization` field with Basic credentials.
    ///
    /// Add the returned field where you want it in your ordered header list.
    /// This constructor does not insert it or replace existing fields.
    /// Credentials use ASCII, with no control characters. The username must
    /// be nonempty and contain no colon. An empty password is accepted.
    /// The complete encoded value is limited to 32 KiB.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAuthorization`] when credentials violate these rules.
    pub fn basic_authorization(
        username: impl AsRef<str>,
        password: impl AsRef<str>,
    ) -> Result<Self, InvalidAuthorization> {
        let value = authorization::basic_value(
            username.as_ref(),
            password.as_ref(),
            MAX_AUTHORIZATION_VALUE_BYTES,
        )
        .map_err(InvalidAuthorization::basic)?;
        Ok(Self {
            name: "authorization".into(),
            value: value.into(),
            sensitive: true,
        })
    }

    /// Creates a lowercase, sensitive `authorization` field with a Bearer token.
    ///
    /// Add the returned field where you want it in your ordered header list.
    /// Tokens use ASCII letters, digits, `-`, `.`, `_`, `~`, `+` and `/`,
    /// followed by optional `=` padding. The token must be nonempty.
    /// The complete value is limited to 32 KiB. The token bytes pass through
    /// unchanged. Validation checks syntax and size.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAuthorization`] for invalid syntax or an exceeded limit.
    pub fn bearer_authorization(token: impl AsRef<str>) -> Result<Self, InvalidAuthorization> {
        let value = authorization::bearer_value(token.as_ref())?;
        Ok(Self {
            name: "authorization".into(),
            value: value.into(),
            sensitive: true,
        })
    }

    /// Creates a header to be validated when the request is sent.
    ///
    /// Construction is intentionally infallible so validation of the complete
    /// ordered header list happens once, before the supplied stream is touched.
    #[must_use]
    pub fn new(name: impl Into<Box<str>>, value: impl AsRef<[u8]>) -> Self {
        Self {
            name: Arc::from(name.into()),
            value: Bytes::copy_from_slice(value.as_ref()),
            sensitive: false,
        }
    }

    /// Marks this field as sensitive for compression-layer encoding.
    ///
    /// HTTP/2 and HTTP/3 emit sensitive fields as never-indexed literals.
    /// HTTP/1 wire bytes are unchanged. Debug output redacts the value.
    ///
    /// A `cookie` field is the exception when the profile splits it into
    /// crumbs: [`Http2CookieCrumbs`](phantom_profile::Http2CookieCrumbs) and
    /// [`Http3CookieCrumbs`](phantom_profile::Http3CookieCrumbs) then choose
    /// each crumb's representation, and the mark only redacts `Debug` output
    /// of this value. Use `Whole` to keep a sensitive `cookie` never-indexed.
    /// On an HTTP/2 connection to a proxy, a `proxy-authorization` field is the
    /// other exception when
    /// [`Http2SensitiveProxyAuthorization::FieldIndexing`](phantom_profile::Http2SensitiveProxyAuthorization::FieldIndexing)
    /// is set, as it is in the browser recipes: the field indexing rule then
    /// decides its representation. Toward an origin it stays never-indexed.
    #[must_use]
    pub fn sensitive(mut self) -> Self {
        self.sensitive = true;
        self
    }

    /// Returns the exact field-name spelling that will be written.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the field value bytes.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    pub(crate) fn shared_value(&self) -> Bytes {
        self.value.clone()
    }

    pub(crate) fn take_value(&mut self) -> Bytes {
        std::mem::take(&mut self.value)
    }

    /// Returns whether this field is marked sensitive.
    ///
    /// [`Self::sensitive`] describes the exceptions to never indexing a
    /// sensitive field.
    #[must_use]
    pub fn is_sensitive(&self) -> bool {
        self.sensitive
    }

    pub(crate) fn into_name(self) -> Arc<str> {
        self.name
    }
}

impl fmt::Debug for RequestHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("RequestHeader");
        debug.field("name", &self.name);
        if self.sensitive {
            debug.field("value", &"<redacted>");
        } else {
            debug.field("value", &self.value());
        }
        debug.field("sensitive", &self.sensitive).finish()
    }
}

/// Returns whether sending a request twice is harmless, so it may travel as
/// TLS early data: a safe method (RFC 9110, section 9.2.1) with no body and no
/// trailers.
///
/// Chromium sends an HTTP/3 request as early data on the same condition when
/// the caller states no idempotency (`HttpUtil::IsMethodSafe` in
/// `net/http/http_network_transaction.cc` at tag `154.0.8037.58`). Firefox
/// sends a TCP request as early data when its method is safe
/// (`nsHttpRequestHead::IsSafeMethod`,
/// `netwerk/protocol/http/nsHttpRequestHead.cpp:345-360` at tag
/// `FIREFOX_157_0_RELEASE`), which also admits a body and `PROPFIND`,
/// `REPORT`, and `SEARCH`; Phantom holds those back.
#[must_use]
#[doc(hidden)]
pub fn is_replay_safe(method: &Method, has_body: bool, has_trailers: bool) -> bool {
    method.is_safe() && !has_body && !has_trailers
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, io, pin::Pin, task::Poll};

    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue};
    use http_body::{Body, Frame, SizeHint};
    use http_body_util::BodyExt as _;

    use super::{
        AbsoluteForm, InvalidAbsoluteForm, InvalidOriginForm, OriginForm, RequestBody,
        RequestBodyErrorKind, RequestHeader, RequestTrailerName,
    };

    struct TestBody {
        frames: VecDeque<Result<Frame<Bytes>, io::Error>>,
        hint: SizeHint,
    }

    impl Body for TestBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.frames.pop_front())
        }

        fn size_hint(&self) -> SizeHint {
            self.hint
        }
    }

    #[test]
    fn replay_shares_header_bytes_and_preserves_sensitivity() {
        let header = super::RequestHeader::new("x-key", "value").sensitive();
        let mut replay = header.clone();
        assert_eq!(header.name().as_ptr(), replay.name().as_ptr());
        assert_eq!(header.value().as_ptr(), replay.take_value().as_ptr());
        assert_eq!(header.value(), b"value");
        assert!(replay.is_sensitive());
    }

    #[test]
    fn accepts_only_http_absolute_form_targets() -> Result<(), InvalidAbsoluteForm> {
        let target = AbsoluteForm::parse("http://example.test/path?query=yes")?;
        assert_eq!(
            target.uri,
            "http://example.test/path?query=yes"
                .parse::<http::Uri>()
                .map_err(|_| InvalidAbsoluteForm)?
        );
        let root = AbsoluteForm::parse("http://example.test")?;
        assert_eq!(root.uri.path(), "/");

        for value in [
            "/path",
            "example.test/path",
            "ftp://example.test/path",
            "http:///path",
            "http://user@example.test/path",
            "http://example.test/path#fragment",
        ] {
            assert!(AbsoluteForm::parse(value).is_err(), "accepted {value:?}");
        }
        Ok(())
    }

    #[test]
    fn origin_form_shares_the_parsed_path() -> Result<(), Box<dyn std::error::Error>> {
        let uri = "https://example.test/path%20here?query=yes".parse::<http::Uri>()?;
        let target = OriginForm::from_uri(&uri)?;
        assert_eq!(target.as_str(), "/path%20here?query=yes");
        assert_eq!(target.as_str().as_ptr(), uri.path().as_ptr());
        assert!(OriginForm::from_uri(&"*".parse()?).is_err());
        Ok(())
    }

    #[test]
    fn accepts_only_origin_form_targets() -> Result<(), InvalidOriginForm> {
        let target = OriginForm::parse("/path?query=yes")?;
        assert_eq!(target.0.as_str(), "/path?query=yes");

        for value in ["", "*", "example.test/path", "https://example.test/path"] {
            assert!(OriginForm::parse(value).is_err(), "accepted {value:?}");
        }
        Ok(())
    }

    #[test]
    fn invalid_origin_form_error_is_specific_and_stable() -> Result<(), &'static str> {
        let error = match OriginForm::parse("https://example.test/path") {
            Ok(_) => return Err("absolute-form target was accepted"),
            Err(error) => error,
        };

        assert_eq!(error, InvalidOriginForm);
        assert_eq!(
            error.to_string(),
            "request target must be HTTP origin-form beginning with `/` and contain no authority or fragment"
        );
        Ok(())
    }

    #[test]
    fn sensitive_header_debug_output_redacts_the_value() {
        let header = RequestHeader::new("cookie", "secret=value").sensitive();
        let debug = format!("{header:?}");

        assert!(header.is_sensitive());
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("secret=value"));
    }

    #[tokio::test]
    async fn request_body_enforces_exact_length_and_rejects_undeclared_trailers() {
        let body = TestBody {
            frames: VecDeque::from([Ok(Frame::data(Bytes::from_static(b"short")))]),
            hint: SizeHint::with_exact(8),
        };
        let mut body = RequestBody::streaming(body);
        assert_eq!(body.metadata().exact_length(), Some(8));
        assert!(body.frame().await.transpose().is_ok());
        let Err(error) = body.frame().await.transpose() else {
            panic!("short exact body must fail at end of stream");
        };
        assert_eq!(error.kind(), RequestBodyErrorKind::LengthMismatch);

        let body = TestBody {
            frames: VecDeque::from([Ok(Frame::trailers(HeaderMap::new()))]),
            hint: SizeHint::default(),
        };
        let Err(error) = RequestBody::streaming(body).frame().await.transpose() else {
            panic!("request trailers must fail explicitly");
        };
        assert_eq!(error.kind(), RequestBodyErrorKind::TrailersUnsupported);

        let body = TestBody {
            frames: VecDeque::from([Ok(Frame::trailers(HeaderMap::new()))]),
            hint: SizeHint::default(),
        };
        let Err(error) = RequestBody::streaming_with_trailers(body, Vec::new())
            .frame()
            .await
            .transpose()
        else {
            panic!("an empty plan must not enable request trailers");
        };
        assert_eq!(error.kind(), RequestBodyErrorKind::TrailersUnsupported);
    }

    #[tokio::test]
    async fn request_body_reconstructs_declared_trailer_order_spelling_and_sensitivity() {
        let mut trailers = HeaderMap::new();
        let mut first = HeaderValue::from_static("first-secret");
        first.set_sensitive(true);
        trailers.append("x-repeat", first);
        trailers.append("x-repeat", HeaderValue::from_static("second"));
        trailers.insert("x-middle", HeaderValue::from_static("between"));
        let body = TestBody {
            frames: VecDeque::from([
                Ok(Frame::data(Bytes::from_static(b"body"))),
                Ok(Frame::trailers(trailers)),
            ]),
            hint: SizeHint::with_exact(4),
        };
        let mut body = RequestBody::streaming_with_trailers(
            body,
            vec![
                RequestTrailerName::new("X-Repeat"),
                RequestTrailerName::new("X-Middle"),
                RequestTrailerName::new("x-repeat"),
            ],
        );

        assert!(body.metadata().has_trailers());
        assert_eq!(body.trailer_names()[0].name(), "X-Repeat");
        assert!(!body.is_end_stream());
        assert!(body.frame().await.transpose().is_ok());
        let Some(Ok(frame)) = body.frame().await else {
            panic!("declared trailer frame must be present and valid");
        };
        assert!(frame.is_trailers());
        assert!(body.is_end_stream());
        assert!(body.frame().await.is_none());

        let Some(ordered) = body.take_ordered_trailers() else {
            panic!("ordered trailers must be retained for the transport");
        };
        assert_eq!(
            ordered.iter().map(RequestHeader::name).collect::<Vec<_>>(),
            ["X-Repeat", "X-Middle", "x-repeat"]
        );
        assert_eq!(ordered[0].value(), b"first-secret");
        assert!(ordered[0].is_sensitive());
        assert_eq!(ordered[1].value(), b"between");
        assert_eq!(ordered[2].value(), b"second");
        assert!(body.take_ordered_trailers().is_none());

        let debug = format!("{body:?}");
        assert!(debug.contains("trailer_name_count: 3"));
        assert!(!debug.contains("first-secret"));
        assert!(!debug.contains("between"));
    }

    #[tokio::test]
    async fn request_body_reports_missing_or_mismatched_declared_trailers() {
        let missing = TestBody {
            frames: VecDeque::new(),
            hint: SizeHint::default(),
        };
        let mut missing =
            RequestBody::streaming_with_trailers(missing, vec![RequestTrailerName::new("x-final")]);
        let Some(Err(error)) = missing.frame().await else {
            panic!("planned EOF must report missing trailers");
        };
        assert_eq!(error.kind(), RequestBodyErrorKind::TrailersMissing);

        let mut wrong_name = HeaderMap::new();
        wrong_name.insert("x-other", HeaderValue::from_static("value"));
        let mut wrong_multiplicity = HeaderMap::new();
        wrong_multiplicity.append("x-final", HeaderValue::from_static("one"));
        wrong_multiplicity.append("x-final", HeaderValue::from_static("two"));
        for trailers in [wrong_name, wrong_multiplicity] {
            let body = TestBody {
                frames: VecDeque::from([Ok(Frame::trailers(trailers))]),
                hint: SizeHint::default(),
            };
            let mut body = RequestBody::streaming_with_trailers(
                body,
                vec![RequestTrailerName::new("x-final")],
            );
            let Some(Err(error)) = body.frame().await else {
                panic!("name or multiplicity mismatch must fail");
            };
            assert_eq!(error.kind(), RequestBodyErrorKind::TrailersMismatch);
            assert!(body.take_ordered_trailers().is_none());
        }
    }

    #[tokio::test]
    async fn request_body_checks_length_before_declared_trailers() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-final", HeaderValue::from_static("value"));
        let body = TestBody {
            frames: VecDeque::from([Ok(Frame::trailers(trailers))]),
            hint: SizeHint::with_exact(4),
        };
        let mut body =
            RequestBody::streaming_with_trailers(body, vec![RequestTrailerName::new("x-final")]);
        let Some(Err(error)) = body.frame().await else {
            panic!("trailers before the exact body length must fail");
        };
        assert_eq!(error.kind(), RequestBodyErrorKind::LengthMismatch);
        assert!(body.take_ordered_trailers().is_none());
    }

    #[tokio::test]
    async fn request_body_bounds_dynamic_trailer_fields_and_bytes() {
        let mut trailers = HeaderMap::new();
        let Ok(large) = HeaderValue::from_bytes(&vec![b'a'; super::MAX_REQUEST_TRAILER_BYTES])
        else {
            panic!("ASCII value must be valid");
        };
        trailers.insert("x", large);
        let body = TestBody {
            frames: VecDeque::from([Ok(Frame::trailers(trailers))]),
            hint: SizeHint::default(),
        };
        let mut body =
            RequestBody::streaming_with_trailers(body, vec![RequestTrailerName::new("x")]);
        let Some(Err(error)) = body.frame().await else {
            panic!("oversized trailer values must fail");
        };
        assert_eq!(error.kind(), RequestBodyErrorKind::TrailersTooLarge);

        let mut trailers = HeaderMap::new();
        for _ in 0..=super::MAX_REQUEST_TRAILERS {
            trailers.append("x", HeaderValue::from_static("v"));
        }
        let body = TestBody {
            frames: VecDeque::from([Ok(Frame::trailers(trailers))]),
            hint: SizeHint::default(),
        };
        let mut body = RequestBody::streaming_with_trailers(
            body,
            vec![RequestTrailerName::new("x"); super::MAX_REQUEST_TRAILERS + 1],
        );
        let Some(Err(error)) = body.frame().await else {
            panic!("too many trailer fields must fail");
        };
        assert_eq!(error.kind(), RequestBodyErrorKind::TrailersTooLarge);
    }
}
