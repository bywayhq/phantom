use std::{error::Error as StdError, fmt, future::Future, str::Utf8Error};

use bytes::Bytes;
use http::{Response, StatusCode, Uri};

use crate::{
    ContentCoding, HttpProtocol, OrderedResponseHeaders, RequestError, RequestErrorKind,
    ResponseBody,
};

/// Retained trailers after the response body has been fully validated.
///
/// [`ResponseBody::trailers`] does not read the body. [`ResponseExt`] reading methods store
/// this value in the response's extensions, including on parse failures.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResponseTrailers {
    /// The body has not reached its validated end.
    #[default]
    Pending,
    /// The body failed, was abandoned, or lacked ordered trailer metadata.
    Unavailable,
    /// The wire body, content decoder and response authentication completed.
    /// An empty list means no trailer fields were received.
    Complete(OrderedResponseHeaders),
}

#[cfg(feature = "charset")]
mod charset;
#[cfg(feature = "charset")]
pub use charset::ResponseTextDecoder;
#[cfg(feature = "xml")]
mod xml;

/// The response body limit a client applies when neither
/// [`ClientBuilder::response_body_limit`](crate::ClientBuilder::response_body_limit)
/// nor [`RequestBuilder::response_body_limit`](crate::RequestBuilder::response_body_limit)
/// sets one: 16 MiB.
pub const DEFAULT_RESPONSE_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// Reads and checks a response returned by [`RequestBuilder::send`](crate::RequestBuilder::send).
///
/// Each reading method consumes the response and returns it with the body
/// replaced, so status, headers, version and extensions stay available.
///
/// # Body limit
///
/// No reading method is unbounded. Each collects at most the response body
/// limit of the request that produced the response: by default
/// [`DEFAULT_RESPONSE_BODY_LIMIT`], or the value set with
/// [`ClientBuilder::response_body_limit`](crate::ClientBuilder::response_body_limit)
/// or, for one request,
/// [`RequestBuilder::response_body_limit`](crate::RequestBuilder::response_body_limit).
/// The limit counts decoded bytes when content decoding is enabled. A larger
/// body fails with [`ResponseReadErrorKind::BodyLimit`].
///
/// [`ResponseTrailers`] is stored in the extensions after the read. Dropping a
/// reading future cancels the read and drops the body. Reading methods do not
/// check the status; call [`Self::error_for_status`] first.
///
/// ```no_run
/// use phantom::{HttpProtocol, ResponseExt};
///
/// # async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
/// let response = client
///     .get("https://example.com/")?
///     .protocol(HttpProtocol::Http2)
///     .send()
///     .await?
///     .error_for_status()?
///     .bytes()
///     .await?;
/// println!("{}: {} bytes", response.status(), response.body().len());
/// # Ok(())
/// # }
/// ```
///
/// This trait is sealed; only [`Response<ResponseBody>`] implements it.
pub trait ResponseExt: sealed::Sealed + Sized {
    /// Returns an error for a 4xx or 5xx response without reading its body.
    ///
    /// Other status codes pass through unchanged. This check is opt-in.
    ///
    /// # Errors
    ///
    /// Returns [`StatusError`] for client and server error status codes. It
    /// holds the complete, unread response.
    fn error_for_status(self) -> Result<Self, StatusError>;

    /// Collects the body.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseReadErrorKind::BodyLimit`] when the body exceeds the
    /// limit and [`ResponseReadErrorKind::Body`] for any other body failure.
    /// The error retains the response metadata and the original
    /// [`RequestError`]. Partial body data is discarded.
    fn bytes(self) -> impl Future<Output = Result<Response<Bytes>, ResponseReadError>> + Send;

    /// Collects the body as UTF-8 text.
    ///
    /// It requires valid UTF-8 and does not choose a charset from response
    /// headers.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::bytes`], or
    /// [`ResponseReadErrorKind::Utf8`] for invalid UTF-8.
    fn text(self) -> impl Future<Output = Result<Response<String>, ResponseReadError>> + Send;

    /// Collects the body and deserializes it as JSON.
    ///
    /// You choose the output type. A JSON `Content-Type` header is not
    /// required. The limit bounds input data, not memory allocated by
    /// deserialization.
    ///
    /// ```no_run
    /// use phantom::ResponseExt;
    ///
    /// # async fn example(response: phantom::Response<phantom::ResponseBody>) -> Result<(), Box<dyn std::error::Error>> {
    /// let response = response.json::<Vec<String>>().await?;
    /// println!("{} entries", response.body().len());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::bytes`], or
    /// [`ResponseReadErrorKind::Json`] for invalid JSON or data that cannot be
    /// deserialized into `T`.
    #[cfg(feature = "json")]
    fn json<T: serde::de::DeserializeOwned>(
        self,
    ) -> impl Future<Output = Result<Response<T>, ResponseReadError>> + Send;

    /// Reads bounded UTF-8 XML into your chosen type, keeping response metadata.
    ///
    /// Uses [`Self::bytes`] for collection, the body limit and cleanup. The limit counts decoded bytes when content decoding is enabled.
    /// This helper does not check the status, require a Content-Type, choose an HTTP
    /// charset, or enable content decoding. Completed trailers remain in response
    /// extensions; partial data is discarded.
    ///
    /// Accepts one XML document with at most 128 element levels, an optional UTF-8
    /// byte-order mark, and an absent or UTF-8 XML encoding declaration. DOCTYPE
    /// declarations are rejected, including in ignored content. Custom entities and
    /// external resources are not resolved. Attribute fields use `@name`; text
    /// fields use `$text`, following quick-xml's Serde mapping. These checks are not
    /// complete XML well-formedness or schema validation.
    ///
    /// The body limit bounds collected input, not allocations made by deserialization.
    /// Dropping the future cancels a pending body read. Parsing runs synchronously
    /// after collection; cancellation and I/O deadlines cannot preempt that work.
    ///
    /// ```no_run
    /// use phantom::ResponseExt;
    ///
    /// # async fn example(response: phantom::Response<phantom::ResponseBody>) -> Result<(), Box<dyn std::error::Error>> {
    /// #[derive(serde::Deserialize)]
    /// struct Message {
    ///     text: String,
    /// }
    /// let response = response.xml::<Message>().await?;
    /// println!("{}", response.body().text);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a body error, [`ResponseReadErrorKind::Utf8`] for invalid UTF-8,
    /// or [`ResponseReadErrorKind::Xml`] for unsupported XML, malformed input,
    /// or a value that cannot be deserialized into `T`. Errors retain the original
    /// status, headers, version and extensions with a unit body.
    #[cfg(feature = "xml")]
    fn xml<T: serde::de::DeserializeOwned>(
        self,
    ) -> impl Future<Output = Result<Response<T>, ResponseReadError>> + Send;

    /// Collects the body as text in the response's charset, or UTF-8 by default.
    ///
    /// The body limit bounds both the collected bytes and the returned string's
    /// UTF-8 bytes. Conversion uses a fixed scratch buffer and checks the limit
    /// before growing the output. Headers remain the received metadata, including
    /// Content-Type and length.
    ///
    /// Content-Type is validated before reading the body. A missing field or
    /// charset selects UTF-8. One declared charset is matched using Encoding
    /// Standard labels, including aliases such as ISO-8859-1 for Windows-1252.
    /// A UTF-8, UTF-16LE or UTF-16BE byte-order mark then overrides that valid
    /// selection and is removed. Invalid headers and unsupported labels fail even
    /// when a BOM is present. No HTML declarations or other content are inspected.
    /// Malformed byte sequences fail without replacement characters.
    ///
    /// Uses [`Self::bytes`] for input collection and body cleanup. To bound input
    /// and output separately, collect bytes and use [`ResponseTextDecoder`].
    ///
    /// ```no_run
    /// use phantom::ResponseExt;
    ///
    /// # async fn example(response: phantom::Response<phantom::ResponseBody>) -> Result<(), Box<dyn std::error::Error>> {
    /// let response = response.text_with_charset().await?;
    /// println!("{}", response.body());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ResponseReadErrorKind::InvalidContentType`] for a malformed field,
    /// multiple Content-Type fields, or repeated charset parameters, even when
    /// their values agree. Unknown and replacement-encoding labels return
    /// [`ResponseReadErrorKind::UnsupportedCharset`]. Invalid byte sequences return
    /// [`ResponseReadErrorKind::MalformedText`]. Output exceeding the body limit or
    /// failing a bounded allocation returns [`ResponseReadErrorKind::TextLimit`].
    /// Input failures return the errors of [`Self::bytes`].
    #[cfg(feature = "charset")]
    fn text_with_charset(
        self,
    ) -> impl Future<Output = Result<Response<String>, ResponseReadError>> + Send;
}

mod sealed {
    pub trait Sealed {}

    impl Sealed for http::Response<crate::ResponseBody> {}
}

impl ResponseExt for Response<ResponseBody> {
    fn error_for_status(self) -> Result<Self, StatusError> {
        if self.status().is_client_error() || self.status().is_server_error() {
            Err(StatusError {
                response: Box::new(self),
            })
        } else {
            Ok(self)
        }
    }

    fn bytes(self) -> impl Future<Output = Result<Response<Bytes>, ResponseReadError>> + Send {
        let limit = self.body().read_limit();
        collect(self, limit)
    }

    fn text(self) -> impl Future<Output = Result<Response<String>, ResponseReadError>> + Send {
        let limit = self.body().read_limit();
        read_text(self, limit)
    }

    #[cfg(feature = "json")]
    fn json<T: serde::de::DeserializeOwned>(
        self,
    ) -> impl Future<Output = Result<Response<T>, ResponseReadError>> + Send {
        let limit = self.body().read_limit();
        read_json(self, limit)
    }

    #[cfg(feature = "xml")]
    fn xml<T: serde::de::DeserializeOwned>(
        self,
    ) -> impl Future<Output = Result<Response<T>, ResponseReadError>> + Send {
        let limit = self.body().read_limit();
        xml::read_xml(self, limit)
    }

    #[cfg(feature = "charset")]
    fn text_with_charset(
        self,
    ) -> impl Future<Output = Result<Response<String>, ResponseReadError>> + Send {
        let limit = self.body().read_limit();
        charset::read_text_with_charset(self, limit, limit)
    }
}

/// An HTTP error status with its complete, unread response.
///
/// Dropping this error drops the response body. Its formatting includes only
/// the status code, so headers, response metadata and the URL stay private.
pub struct StatusError {
    response: Box<Response<ResponseBody>>,
}

impl StatusError {
    /// Returns the HTTP status that failed the check.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    /// Returns the original response, including its unread body.
    #[must_use]
    pub fn response(&self) -> &Response<ResponseBody> {
        &self.response
    }

    /// Returns the original response for metadata or body changes.
    pub fn response_mut(&mut self) -> &mut Response<ResponseBody> {
        &mut self.response
    }

    /// Recovers the complete response without reading its body.
    #[must_use]
    pub fn into_response(self) -> Response<ResponseBody> {
        *self.response
    }
}

impl fmt::Debug for StatusError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StatusError")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for StatusError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "response has error status {}", self.status())
    }
}

impl StdError for StatusError {}

async fn collect(
    response: Response<ResponseBody>,
    maximum_bytes: usize,
) -> Result<Response<Bytes>, ResponseReadError> {
    let (mut parts, mut body) = response.into_parts();
    let result = body.collect_remaining_with_limit(maximum_bytes).await;
    parts.extensions.insert(body.into_trailers());
    match result {
        Ok(bytes) => Ok(Response::from_parts(parts, bytes)),
        Err(error) => {
            // The decoded-byte cap of content decoding names its protocol.
            let cause = if error.kind() == RequestErrorKind::ResponseBodyLimit
                && error.protocol().is_none()
            {
                ResponseReadCause::BodyLimit(maximum_bytes, error)
            } else {
                ResponseReadCause::Body(error)
            };
            Err(ResponseReadError {
                response: Box::new(Response::from_parts(parts, ())),
                cause,
            })
        }
    }
}

async fn read_text(
    response: Response<ResponseBody>,
    maximum_bytes: usize,
) -> Result<Response<String>, ResponseReadError> {
    let response = collect(response, maximum_bytes).await?;
    let (parts, bytes) = response.into_parts();
    match std::str::from_utf8(&bytes) {
        Ok(text) => Ok(Response::from_parts(parts, text.to_owned())),
        Err(error) => Err(ResponseReadError {
            response: Box::new(Response::from_parts(parts, ())),
            cause: ResponseReadCause::Utf8(error),
        }),
    }
}

#[cfg(feature = "json")]
async fn read_json<T: serde::de::DeserializeOwned>(
    response: Response<ResponseBody>,
    maximum_bytes: usize,
) -> Result<Response<T>, ResponseReadError> {
    let response = collect(response, maximum_bytes).await?;
    let (parts, bytes) = response.into_parts();
    match serde_json::from_slice(&bytes) {
        Ok(value) => Ok(Response::from_parts(parts, value)),
        Err(error) => Err(ResponseReadError {
            response: Box::new(Response::from_parts(parts, ())),
            cause: ResponseReadCause::Json(error),
        }),
    }
}

/// The reason a bounded response read failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResponseReadErrorKind {
    /// The body failed.
    Body,
    /// The body exceeded the response body limit. [`ResponseReadError::body_limit`]
    /// returns it.
    BodyLimit,
    /// The collected bytes are not valid UTF-8.
    Utf8,
    /// The Content-Type field is malformed, repeated, or repeats charset.
    #[cfg(feature = "charset")]
    InvalidContentType,
    /// The declared charset is unknown or maps to the replacement encoding.
    #[cfg(feature = "charset")]
    UnsupportedCharset,
    /// The body contains malformed bytes for its selected encoding.
    #[cfg(feature = "charset")]
    MalformedText,
    /// UTF-8 output exceeds its byte limit, or a bounded text allocation fails.
    #[cfg(feature = "charset")]
    TextLimit,
    /// The collected JSON could not be deserialized.
    #[cfg(feature = "json")]
    Json,
    /// The XML is unsupported, malformed, or could not be deserialized.
    #[cfg(feature = "xml")]
    Xml,
}

/// A response read failure with the original status, headers and metadata.
///
/// The body has been dropped. [`Self::response`] and [`Self::into_response`]
/// expose the unchanged response parts with a unit body. Formatting includes
/// only status and failure category. [`StdError::source`] returns the original
/// body, UTF-8, JSON or XML error for detailed inspection. Charset failures expose
/// their category through [`Self::kind`] without retaining supplied text.
pub struct ResponseReadError {
    response: Box<Response<()>>,
    cause: ResponseReadCause,
}

enum ResponseReadCause {
    Body(RequestError),
    BodyLimit(usize, RequestError),
    Utf8(Utf8Error),
    #[cfg(feature = "charset")]
    Charset(charset::TextError),
    #[cfg(feature = "json")]
    Json(serde_json::Error),
    #[cfg(feature = "xml")]
    Xml(xml::XmlError),
}

impl ResponseReadError {
    /// Returns the stable failure category.
    #[must_use]
    pub const fn kind(&self) -> ResponseReadErrorKind {
        match &self.cause {
            ResponseReadCause::Body(_) => ResponseReadErrorKind::Body,
            ResponseReadCause::BodyLimit(..) => ResponseReadErrorKind::BodyLimit,
            ResponseReadCause::Utf8(_) => ResponseReadErrorKind::Utf8,
            #[cfg(feature = "charset")]
            ResponseReadCause::Charset(error) => error.kind(),
            #[cfg(feature = "json")]
            ResponseReadCause::Json(_) => ResponseReadErrorKind::Json,
            #[cfg(feature = "xml")]
            ResponseReadCause::Xml(_) => ResponseReadErrorKind::Xml,
        }
    }

    /// Returns the original body error, including its typed classification.
    #[must_use]
    pub const fn request_error(&self) -> Option<&RequestError> {
        match &self.cause {
            ResponseReadCause::Body(error) | ResponseReadCause::BodyLimit(_, error) => Some(error),
            _ => None,
        }
    }

    /// Returns the exceeded limit of a [`ResponseReadErrorKind::BodyLimit`]
    /// failure, in bytes.
    #[must_use]
    pub const fn body_limit(&self) -> Option<usize> {
        match &self.cause {
            ResponseReadCause::BodyLimit(limit, _) => Some(*limit),
            _ => None,
        }
    }

    /// Returns the original response metadata with a unit body.
    #[must_use]
    pub fn response(&self) -> &Response<()> {
        &self.response
    }

    /// Returns the original response metadata for changes.
    pub fn response_mut(&mut self) -> &mut Response<()> {
        &mut self.response
    }

    /// Recovers the original response metadata with a unit body.
    #[must_use]
    pub fn into_response(self) -> Response<()> {
        *self.response
    }
}

impl fmt::Debug for ResponseReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResponseReadError")
            .field("status", &self.response.status())
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ResponseReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self.kind() {
            ResponseReadErrorKind::Body => "response body read failed",
            ResponseReadErrorKind::BodyLimit => {
                return write!(
                    formatter,
                    "response body exceeds the {}-byte limit; raise it with \
                     RequestBuilder::response_body_limit or \
                     ClientBuilder::response_body_limit (HTTP {})",
                    self.body_limit().unwrap_or_default(),
                    self.response.status()
                );
            }
            ResponseReadErrorKind::Utf8 => "response body is not valid UTF-8",
            #[cfg(feature = "charset")]
            ResponseReadErrorKind::InvalidContentType => "response Content-Type is invalid",
            #[cfg(feature = "charset")]
            ResponseReadErrorKind::UnsupportedCharset => "response charset is unsupported",
            #[cfg(feature = "charset")]
            ResponseReadErrorKind::MalformedText => "response text contains malformed bytes",
            #[cfg(feature = "charset")]
            ResponseReadErrorKind::TextLimit => "response text exceeds its resource limit",
            #[cfg(feature = "json")]
            ResponseReadErrorKind::Json => "response body could not be read as JSON",
            #[cfg(feature = "xml")]
            ResponseReadErrorKind::Xml => "response body could not be read as XML",
        };
        write!(formatter, "{message} (HTTP {})", self.response.status())
    }
}

impl StdError for ResponseReadError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.cause {
            ResponseReadCause::Body(error) | ResponseReadCause::BodyLimit(_, error) => Some(error),
            ResponseReadCause::Utf8(error) => Some(error),
            #[cfg(feature = "charset")]
            ResponseReadCause::Charset(_) => None,
            #[cfg(feature = "json")]
            ResponseReadCause::Json(error) => Some(error),
            #[cfg(feature = "xml")]
            ResponseReadCause::Xml(error) => Some(error),
        }
    }
}

/// The final URL, protocol and retry counts for an HTTP response.
///
/// You can retrieve it through [`http::Response::extensions`] on each
/// successful HTTP response.
#[derive(Clone, Eq, PartialEq)]
pub struct ResponseInfo {
    effective_uri: Uri,
    redirect_count: usize,
    retries_performed: usize,
    protocol: HttpProtocol,
    decoded_content_codings: Box<[ContentCoding]>,
}

impl fmt::Debug for ResponseInfo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResponseInfo")
            .field("redirect_count", &self.redirect_count)
            .field("retries_performed", &self.retries_performed)
            .field("protocol", &self.protocol)
            .field("decoded_content_codings", &self.decoded_content_codings)
            .finish_non_exhaustive()
    }
}

impl ResponseInfo {
    pub(crate) fn new(
        effective_uri: Uri,
        redirect_count: usize,
        retries_performed: usize,
        protocol: HttpProtocol,
        decoded_content_codings: Box<[ContentCoding]>,
    ) -> Self {
        Self {
            effective_uri,
            redirect_count,
            retries_performed,
            protocol,
            decoded_content_codings,
        }
    }

    /// Returns the URL that produced this response.
    #[must_use]
    pub fn effective_uri(&self) -> &Uri {
        &self.effective_uri
    }

    /// Returns the number of redirects followed before this response.
    #[must_use]
    pub const fn redirects_followed(&self) -> usize {
        self.redirect_count
    }

    /// Returns the number of connection-setup retries performed before this response.
    ///
    /// Counts retries under
    /// [`RetryPolicy::connection_failures`](crate::RetryPolicy::connection_failures)
    /// across all redirect hops. A retry counts when its setup attempt starts.
    /// Redirects, status retries, reused-connection and `GOAWAY` replays,
    /// proxy-authentication replays, `Critical-CH` retries, and the HTTP/2
    /// fallback are not counted.
    #[must_use]
    pub const fn retries_performed(&self) -> usize {
        self.retries_performed
    }

    /// Returns the HTTP protocol that produced this response.
    #[must_use]
    pub const fn protocol(&self) -> HttpProtocol {
        self.protocol
    }

    /// Returns the content codings the body decodes, in `Content-Encoding` order.
    ///
    /// Empty unless [`ContentDecoding::advertised`](crate::ContentDecoding::advertised)
    /// was set and the response used a supported, advertised coding chain.
    #[must_use]
    pub fn decoded_content_codings(&self) -> &[ContentCoding] {
        &self.decoded_content_codings
    }
}

#[cfg(test)]
mod tests {
    use super::ResponseInfo;
    use crate::HttpProtocol;

    #[test]
    fn debug_omits_the_effective_uri() -> Result<(), Box<dyn std::error::Error>> {
        let info = ResponseInfo::new(
            "https://example.test/private?token=secret".parse()?,
            2,
            3,
            HttpProtocol::Http2,
            Box::default(),
        );
        let debug = format!("{info:?}");

        assert!(debug.contains("redirect_count: 2"));
        assert!(debug.contains("retries_performed: 3"));
        assert!(debug.contains("protocol: Http2"));
        assert!(!debug.contains("private"));
        assert!(!debug.contains("secret"));
        Ok(())
    }
}
