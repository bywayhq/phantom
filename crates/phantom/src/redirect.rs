use std::{error::Error, fmt, future::Future, num::NonZeroUsize, pin::Pin, sync::Arc};

use http::{Method, StatusCode, header::HeaderName};
use phantom_net::request::RequestHeader;
use phantom_profile::ClientHintSettings;
use url::Url;

use crate::{RequestError, request::RequestBodySource};

mod history;
pub use history::{RedirectHistory, RedirectHop};

/// Client policy for following HTTP redirects.
///
/// A client follows up to ten redirects by default, as
/// [`RedirectPolicy::default`] describes. [`RedirectPolicy::none`] returns
/// every redirect response to the caller. Set the policy for a whole client with
/// [`ClientBuilder::redirect_policy`](crate::ClientBuilder::redirect_policy),
/// or replace it for one request with
/// [`RequestBuilder::redirect_policy`](crate::RequestBuilder::redirect_policy).
/// Use [`RedirectPolicy::custom`] to decide which resolved URLs to follow.
/// Cloning a policy shares its callback. Callbacks may carry state and are not
/// required to be unwind safe.
///
/// A 301, 302, 303, 307, or 308 is followed to an `http://` or `https://`
/// target, except from `https://` to `http://`, which is returned unchanged
/// unless [`Self::allow_https_downgrade`] is set. A client with a
/// [`ClientBuilder::client_certificate`](crate::ClientBuilder::client_certificate)
/// also returns a redirect to another `https://` origin that has no
/// certificate of its own from
/// [`client_certificate_for`](crate::ClientBuilder::client_certificate_for),
/// so the client-wide identity is not presented to an origin a server chose.
/// Any other resolved `Location` scheme fails with
/// [`RequestErrorKind::Redirect`](crate::RequestErrorKind::Redirect). A
/// redirect without `Location` is returned unchanged. More than one
/// `Location`, a location that does not resolve, or a hop past the limit
/// also fails with that kind, and the redirect response is not returned.
///
/// Each hop keeps the request's explicit route overrides and protocol rule,
/// its total timeout, and its retry budget. Environment routing selects a
/// route for each new logical origin, as [`crate::EnvironmentProxies`] describes.
/// An unsupported hop fails before it is sent, with the same typed error
/// the first request would get. A 307 or 308 resends
/// the method and body; a one-shot streaming body cannot be resent and fails
/// with [`RequestErrorKind::RequestBody`](crate::RequestErrorKind::RequestBody).
/// A cross-origin hop, including a change between `http://` and `https://`,
/// removes `Authorization`, `Cookie`, `Cookie2`, and `Proxy-Authorization`
/// fields and trailers, including the fields a request template sends
/// itself, from that hop and every later one.
/// Register other credential fields with [`Self::credential_headers`].
/// A header's sensitive mark controls encoding and logging, not redirects.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroUsize;
///
/// use phantom::profile::ClientProfile;
/// use phantom::{Client, RedirectPolicy};
///
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let policy = RedirectPolicy::limited(NonZeroUsize::new(5).expect("five is nonzero"));
/// let profile = ClientProfile::browser("chrome-159-windows")?;
/// let client = Client::builder(profile).redirect_policy(policy).build()?;
/// # drop(client);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RedirectPolicy {
    maximum: Option<NonZeroUsize>,
    callback: Option<RedirectCallback>,
    credential_headers: Vec<HeaderName>,
    https_downgrade: bool,
}

type SyncCallback = dyn Fn(&RedirectAttempt<'_>) -> RedirectDecision + Send + Sync;
type AsyncCallback = dyn for<'a, 'context> Fn(
        &'a RedirectAttempt<'context>,
    ) -> Pin<
        Box<dyn Future<Output = Result<RedirectDecision, RedirectCallbackError>> + Send + 'a>,
    > + Send
    + Sync;

#[derive(Clone)]
enum RedirectCallback {
    Sync(Arc<SyncCallback>),
    Async(Arc<AsyncCallback>),
}

/// A redirect callback failure whose formatting omits the underlying cause.
///
/// Inspect [`Error::source`] for the original error. This stops the request
/// without sending the proposed hop.
pub struct RedirectCallbackError(Box<dyn Error + Send + Sync>);

impl RedirectCallbackError {
    /// Wraps an error returned by your redirect callback.
    #[must_use]
    pub fn new(source: impl Error + Send + Sync + 'static) -> Self {
        Self(Box::new(source))
    }
}

impl fmt::Debug for RedirectCallbackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RedirectCallbackError { .. }")
    }
}

impl fmt::Display for RedirectCallbackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("redirect callback failed")
    }
}

impl Error for RedirectCallbackError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

impl fmt::Debug for RedirectPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedirectPolicy")
            .field("maximum", &self.maximum)
            .field("custom", &self.callback.is_some())
            .field("credential_header_count", &self.credential_headers.len())
            .field("https_downgrade", &self.https_downgrade)
            .finish()
    }
}

/// What to do with a proposed redirect hop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RedirectDecision {
    /// Follow the hop using the existing replay and credential rules.
    Follow,
    /// Return this redirect response, including its unread body.
    Stop,
    /// Fail with [`RequestErrorKind::Redirect`](crate::RequestErrorKind::Redirect).
    Reject,
}

/// A redirect target after resolving `Location` against the current URL.
///
/// The callback borrows this value before sending the next hop. URLs may contain
/// credentials or sensitive paths and queries, so debug output omits them.
/// This describes a URL, not DNS results or a connected IP address.
#[derive(Clone, Copy)]
pub struct RedirectAttempt<'a> {
    from: &'a Url,
    to: &'a Url,
    status: StatusCode,
    method: &'a Method,
    next_method: &'a Method,
    hop: usize,
}

impl RedirectAttempt<'_> {
    /// Returns the URL that produced the redirect response.
    #[must_use]
    pub const fn from_url(&self) -> &Url {
        self.from
    }

    /// Returns the resolved destination URL.
    #[must_use]
    pub const fn to_url(&self) -> &Url {
        self.to
    }

    /// Returns the redirect response's status.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the method that produced the redirect response.
    #[must_use]
    pub const fn method(&self) -> &Method {
        self.method
    }

    /// Returns the method that following the redirect would send.
    #[must_use]
    pub const fn next_method(&self) -> &Method {
        self.next_method
    }

    /// Returns the proposed hop number, starting at one.
    #[must_use]
    pub const fn hop(&self) -> usize {
        self.hop
    }
}

impl fmt::Debug for RedirectAttempt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedirectAttempt")
            .field("status", &self.status)
            .field("method", &self.method)
            .field("next_method", &self.next_method)
            .field("hop", &self.hop)
            .finish_non_exhaustive()
    }
}

/// The number of redirects [`RedirectPolicy::default`] follows.
const DEFAULT_MAXIMUM: NonZeroUsize = NonZeroUsize::new(10).unwrap();

impl Default for RedirectPolicy {
    /// Follows up to ten redirects, the client default.
    fn default() -> Self {
        Self::limited(DEFAULT_MAXIMUM)
    }
}

impl RedirectPolicy {
    /// Leaves redirect responses visible to the caller.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            maximum: None,
            callback: None,
            credential_headers: Vec::new(),
            https_downgrade: false,
        }
    }

    /// Follows at most `maximum` redirect responses per request.
    ///
    /// A redirect that would exceed `maximum` fails with
    /// [`RequestErrorKind::Redirect`](crate::RequestErrorKind::Redirect).
    #[must_use]
    pub const fn limited(maximum: NonZeroUsize) -> Self {
        Self {
            maximum: Some(maximum),
            callback: None,
            credential_headers: Vec::new(),
            https_downgrade: false,
        }
    }

    /// Consults `callback` before each hop, following at most `maximum` hops.
    ///
    /// The callback runs synchronously after resolving and validating `Location`.
    /// It can restrict destination URLs, stop with the original response, or
    /// reject the hop. It cannot override the hop limit, replay rules, total
    /// deadline or shared attempt budget. Keep callbacks short and nonblocking.
    /// Cloned policies share the callback, which can run concurrently.
    ///
    /// DNS and connection setup happen later. This callback does not enforce
    /// restrictions on resolved IP addresses.
    ///
    /// ```
    /// use std::num::NonZeroUsize;
    /// use phantom::{RedirectDecision, RedirectPolicy};
    ///
    /// let policy = RedirectPolicy::custom(NonZeroUsize::MIN, |attempt| {
    ///     if attempt.from_url().origin() == attempt.to_url().origin() {
    ///         RedirectDecision::Follow
    ///     } else {
    ///         RedirectDecision::Stop
    ///     }
    /// });
    /// ```
    #[must_use]
    pub fn custom(
        maximum: NonZeroUsize,
        callback: impl Fn(&RedirectAttempt<'_>) -> RedirectDecision + Send + Sync + 'static,
    ) -> Self {
        Self {
            maximum: Some(maximum),
            callback: Some(RedirectCallback::Sync(Arc::new(callback))),
            credential_headers: Vec::new(),
            https_downgrade: false,
        }
    }

    /// Awaits a decision before each hop, following at most `maximum` hops.
    ///
    /// The callback shares the request's total deadline and can run concurrently
    /// for independent requests. Cancellation or timeout drops its future.
    /// Returning an error stops the request with
    /// [`RequestErrorKind::Redirect`](crate::RequestErrorKind::Redirect), keeping
    /// that error as its source. Other redirect rules match [`Self::custom`].
    ///
    /// ```
    /// use std::num::NonZeroUsize;
    /// use phantom::{RedirectDecision, RedirectPolicy};
    ///
    /// let policy = RedirectPolicy::custom_async(NonZeroUsize::MIN, |attempt| {
    ///     Box::pin(async move {
    ///         Ok(if attempt.from_url().origin() == attempt.to_url().origin() {
    ///             RedirectDecision::Follow
    ///         } else {
    ///             RedirectDecision::Stop
    ///         })
    ///     })
    /// });
    /// ```
    #[must_use]
    pub fn custom_async<F>(maximum: NonZeroUsize, callback: F) -> Self
    where
        F: for<'a, 'context> Fn(
                &'a RedirectAttempt<'context>,
            ) -> Pin<
                Box<
                    dyn Future<Output = Result<RedirectDecision, RedirectCallbackError>>
                        + Send
                        + 'a,
                >,
            > + Send
            + Sync
            + 'static,
    {
        Self {
            maximum: Some(maximum),
            callback: Some(RedirectCallback::Async(Arc::new(callback))),
            credential_headers: Vec::new(),
            https_downgrade: false,
        }
    }

    pub(crate) fn has_async_callback(&self) -> bool {
        matches!(self.callback, Some(RedirectCallback::Async(_)))
    }

    /// Replaces the additional credential names removed on cross-origin hops.
    ///
    /// Names ignore ASCII case. The four standard credential fields are always
    /// removed. Registered names leave caller headers, static trailers, template
    /// literal or conditional fields, and caller slots at the first cross-origin
    /// hop. They stay removed if a later hop returns to the original origin.
    /// Same-origin hops preserve them. Hooks run once, so their fields follow
    /// these rules. Generated cookies, client hints and proxy credentials keep
    /// their own destination policies. A cross-origin hop that retains a buffered
    /// body with declared credential trailers fails with a redirect error.
    /// This does not enable redirects.
    ///
    /// ```
    /// use std::num::NonZeroUsize;
    /// use http::header::HeaderName;
    /// use phantom::RedirectPolicy;
    ///
    /// let policy = RedirectPolicy::limited(NonZeroUsize::MIN)
    ///     .credential_headers([HeaderName::from_static("x-api-key")]);
    /// ```
    #[must_use]
    pub fn credential_headers(mut self, names: impl IntoIterator<Item = HeaderName>) -> Self {
        self.credential_headers = names.into_iter().collect();
        self
    }

    /// Follows a redirect from an `https://` URL to an `http://` one.
    ///
    /// By default such a redirect is returned to the caller unchanged, without
    /// consulting a callback, so that a request does not leave TLS on the
    /// server's word. Allowing it still drops credential headers, because the
    /// hop is cross-origin.
    ///
    /// ```
    /// use phantom::RedirectPolicy;
    ///
    /// let policy = RedirectPolicy::default().allow_https_downgrade();
    /// ```
    #[must_use]
    pub fn allow_https_downgrade(mut self) -> Self {
        self.https_downgrade = true;
        self
    }

    /// Returns the configured redirect limit, or `None` when following is disabled.
    #[must_use]
    pub const fn max_hops(&self) -> Option<NonZeroUsize> {
        self.maximum
    }

    pub(crate) fn removes_credential_header(&self, name: &str) -> bool {
        is_credential_header(name)
            || self
                .credential_headers
                .iter()
                .any(|credential| name.eq_ignore_ascii_case(credential.as_str()))
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum RedirectAction {
    Stop,
    Follow { same_origin: bool },
}

pub(crate) struct RedirectTarget {
    url: Url,
    status: StatusCode,
}

impl RedirectTarget {
    pub(crate) fn url(&self) -> &Url {
        &self.url
    }
}

pub(crate) struct RedirectState {
    policy: RedirectPolicy,
    current_url: Url,
    method: Method,
    headers: Vec<RequestHeader>,
    trailers: Vec<RequestHeader>,
    body: RequestBodySource,
    followed: usize,
}

impl RedirectState {
    pub(crate) fn new(
        policy: RedirectPolicy,
        current_url: Url,
        method: Method,
        headers: Vec<RequestHeader>,
        trailers: Vec<RequestHeader>,
        body: RequestBodySource,
    ) -> Self {
        Self {
            policy,
            current_url,
            method,
            headers,
            trailers,
            body,
            followed: 0,
        }
    }

    pub(crate) fn policy(&self) -> &RedirectPolicy {
        &self.policy
    }

    pub(crate) fn current_url(&self) -> &Url {
        &self.current_url
    }

    pub(crate) fn method(&self) -> &Method {
        &self.method
    }

    pub(crate) fn headers(&self) -> &[RequestHeader] {
        &self.headers
    }

    pub(crate) fn trailers(&self) -> &[RequestHeader] {
        &self.trailers
    }

    #[cfg(test)]
    pub(crate) fn body(&self) -> Option<&bytes::Bytes> {
        self.body.replayable_bytes()
    }

    pub(crate) fn body_mut(&mut self) -> &mut RequestBodySource {
        &mut self.body
    }

    pub(crate) fn followed(&self) -> usize {
        self.followed
    }

    pub(crate) fn strip_client_hints(&mut self, settings: &ClientHintSettings, managed: &[&str]) {
        self.headers.retain(|header| {
            crate::request::template::is_managed(managed, header.name())
                || !settings
                    .hints()
                    .iter()
                    .any(|hint| header.name().eq_ignore_ascii_case(hint.name()))
        });
    }

    pub(crate) fn prepare<B>(
        &self,
        response: &http::Response<B>,
    ) -> Result<Option<RedirectTarget>, RequestError> {
        if !is_redirect(response.status()) {
            return Ok(None);
        }

        let Some(maximum) = self.policy.maximum else {
            return Ok(None);
        };

        let mut locations = response.headers().get_all(http::header::LOCATION).iter();
        let Some(location) = locations.next() else {
            return Ok(None);
        };

        if locations.next().is_some() {
            return Err(RequestError::ambiguous_redirect_location());
        }

        if self.followed >= maximum.get() {
            return Err(RequestError::redirect_limit());
        }

        let location = location
            .to_str()
            .map_err(RequestError::invalid_redirect_header)?;
        let next_url = self
            .current_url
            .join(location)
            .map_err(RequestError::invalid_redirect_url)?;
        if !matches!(next_url.scheme(), "http" | "https") {
            return Err(RequestError::redirect_scheme());
        }
        if self.current_url.scheme() == "https"
            && next_url.scheme() == "http"
            && !self.policy.https_downgrade
        {
            return Ok(None);
        }

        Ok(Some(RedirectTarget {
            url: next_url,
            status: response.status(),
        }))
    }

    pub(crate) async fn follow(
        &mut self,
        target: Option<RedirectTarget>,
    ) -> Result<RedirectAction, RequestError> {
        let Some(RedirectTarget {
            url: next_url,
            status,
        }) = target
        else {
            return Ok(RedirectAction::Stop);
        };

        if let Some(callback) = &self.policy.callback {
            let next_method = if changes_to_get(status, &self.method) {
                &Method::GET
            } else {
                &self.method
            };
            let attempt = RedirectAttempt {
                from: &self.current_url,
                to: &next_url,
                status,
                method: &self.method,
                next_method,
                hop: self.followed + 1,
            };
            let decision = match callback {
                RedirectCallback::Sync(callback) => callback(&attempt),
                RedirectCallback::Async(callback) => callback(&attempt)
                    .await
                    .map_err(RequestError::redirect_callback)?,
            };
            match decision {
                RedirectDecision::Follow => {}
                RedirectDecision::Stop => return Ok(RedirectAction::Stop),
                RedirectDecision::Reject => {
                    return Err(RequestError::invalid_redirect_target(
                        "redirect callback rejected the target",
                    ));
                }
            }
        }

        if changes_to_get(status, &self.method) {
            self.method = Method::GET;
            self.body.clear();
            self.trailers.clear();
            self.headers.retain(|header| !is_body_header(header.name()));
        }
        let same_origin = self.current_url.origin() == next_url.origin();
        if !same_origin {
            if self.body.has_credential_trailers(&self.policy) {
                return Err(RequestError::invalid_redirect_target(
                    "cross-origin redirect cannot replay body-produced credential trailers",
                ));
            }
            self.headers
                .retain(|header| !self.policy.removes_credential_header(header.name()));
            self.trailers
                .retain(|header| !self.policy.removes_credential_header(header.name()));
        }

        self.current_url = next_url;
        self.followed += 1;
        Ok(RedirectAction::Follow { same_origin })
    }
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn changes_to_get(status: StatusCode, method: &Method) -> bool {
    match status {
        StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND => *method == Method::POST,
        StatusCode::SEE_OTHER => *method != Method::GET && *method != Method::HEAD,
        StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => false,
        _ => false,
    }
}

fn is_body_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-encoding")
        || name.eq_ignore_ascii_case("content-language")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("content-location")
        || name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("transfer-encoding")
}

/// Whether a field carries credentials that a cross-origin hop removes.
pub(crate) fn is_credential_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("cookie2")
        || name.eq_ignore_ascii_case("proxy-authorization")
}

#[cfg(test)]
mod tests;
