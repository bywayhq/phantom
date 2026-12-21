use std::time::Duration;

use http::{Method, Response};

use super::{
    RequestBodySource, ResolvedRequest,
    replay::{ReplayClass, ReplayState},
};
use crate::{
    Client, HttpProtocol, RequestError, ResponseBody,
    retry::ConnectionSetupRetryState,
    session::{
        client_hints::{AcceptChRestart, RestartHints},
        http3_pool,
    },
    timeout::TimeoutBudget,
};

pub(super) fn may_replay_unanswered(
    retries: &ConnectionSetupRetryState,
    body: &RequestBodySource,
) -> bool {
    (retries.replays_reused_connections() || retries.replays_unprocessed_requests())
        && body.can_replay()
}

// ACCEPT_CH arrives before any write, so even a streaming body is still unpolled.
pub(super) fn begin_accept_ch_restart(
    restart: AcceptChRestart,
    restart_hints: &mut RestartHints,
    body: &mut RequestBodySource,
    replays: &mut ReplayState,
) {
    replays.record_accept_ch_restart();
    let restarts = restart_hints.add(&restart.hints);
    body.restore(restart.body);
    tracing::debug!(
        restart = restarts,
        hints_added = restart.hints.len(),
        reason = "accept_ch",
        "restarting request with the client hints its connection's ACCEPT_CH asks for"
    );
}

pub(super) fn retries_misdirected(client: &Client, request: &ResolvedRequest) -> bool {
    client
        .inner
        .transport
        .connectors_for(&request.endpoint)
        .http3
        .is_some_and(|connector| {
            connector.misdirected_request_policy()
                == phantom_profile::Http3MisdirectedRequest::RetryFirst
        })
}

pub(super) fn begin_misdirected_retry(
    client: &Client,
    request: &ResolvedRequest,
    response: &Response<ResponseBody>,
    body: &RequestBodySource,
    retries: &ConnectionSetupRetryState,
    replays: &mut ReplayState,
) -> Result<bool, RequestError> {
    if !retries_misdirected(client, request) {
        return Ok(false);
    }
    client.invalidate_origin_dns(&request.endpoint);
    if !body.can_replay() || !replays.try_begin_misdirected() {
        return Ok(false);
    }
    http3_pool::retire_response_connection(response);
    retries.ensure_http_attempt_available(Some(HttpProtocol::Http3))?;
    Ok(true)
}

// PING failure retries use the profile budget independently of caller policy.
pub(super) fn begin_http2_ping_failure_replay(
    error: &RequestError,
    method: &Method,
    body: &RequestBodySource,
    replays: &mut ReplayState,
) -> bool {
    if !error.is_http2_ping_failure()
        || !body.can_replay()
        || !replays.try_begin(ReplayClass::Http2PingFailure, method)
    {
        return false;
    }
    tracing::debug!(
        reason = "http2_ping_failed",
        "sending the request again after its connection's PING failed"
    );
    true
}

pub(super) fn begin_reused_connection_replay(
    error: &RequestError,
    method: &Method,
    body: &RequestBodySource,
    retries: &mut ConnectionSetupRetryState,
    replays: &mut ReplayState,
) -> bool {
    if !retries.replays_reused_connections()
        || !retries.caller_retry_available()
        || !error.is_reused_connection_close()
        || !body.can_replay()
        || !replays.try_begin(ReplayClass::ReusedConnection, method)
    {
        return false;
    }
    retries.record_reused_connection_replay();
    true
}

// The peer reported no processing, so even non-idempotent methods are eligible.
pub(super) fn begin_unprocessed_replay(
    error: &RequestError,
    method: &Method,
    body: &RequestBodySource,
    retries: &mut ConnectionSetupRetryState,
    replays: &mut ReplayState,
) -> bool {
    if !error.is_unprocessed_request()
        || !retries.unprocessed_replay_available()
        || !body.can_replay()
        || !replays.try_begin(ReplayClass::Unprocessed, method)
    {
        return false;
    }
    retries.record_unprocessed_replay(error.protocol());
    true
}

pub(super) fn begin_http2_fallback(
    error: &RequestError,
    method: &Method,
    body: &RequestBodySource,
    retries: &mut ConnectionSetupRetryState,
    replays: &mut ReplayState,
) -> bool {
    if !retries.falls_back_to_http2()
        || !retries.caller_retry_available()
        || !error.is_http3_setup_failure()
        || !body.can_replay()
        || !replays.try_begin(ReplayClass::Http2Fallback, method)
    {
        return false;
    }
    retries.record_http2_fallback(error);
    true
}

// Dropping the intermediate response retires an incomplete H1 connection or cancels the H2/H3 stream.
pub(super) fn begin_status_retry<B>(
    response: &Response<B>,
    method: &Method,
    body: &RequestBodySource,
    timeout_budget: TimeoutBudget,
    retries: &mut ConnectionSetupRetryState,
    replays: &mut ReplayState,
) -> Option<Duration> {
    let status = response.status();
    let delay = retries.status_retry_delay(status, response.headers())?;
    // A delay that cannot finish before the total deadline would only turn
    // this usable response into a timeout.
    if timeout_budget
        .remaining_total()
        .is_some_and(|remaining| delay >= remaining)
    {
        return None;
    }
    if !body.can_replay() || !replays.try_begin(ReplayClass::Status, method) {
        return None;
    }
    retries.record_status_retry(status, delay);
    Some(delay)
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, time::Duration};

    use http::{Method, Response, StatusCode};
    use phantom_net::http2::Http2Error;
    use tracing::Span;

    use super::{begin_http2_fallback, begin_reused_connection_replay, begin_status_retry};
    use crate::{
        HttpProtocol, RequestError, RequestTimeouts, RetryPolicy, StatusRetry, TimeoutPhase,
        request::{RequestBodySource, replay::ReplayState},
        retry::ConnectionSetupRetryState,
        timeout::TimeoutBudget,
    };

    fn status_policy() -> Result<RetryPolicy, crate::StatusRetryError> {
        Ok(RetryPolicy::none()
            .with_status_retry(StatusRetry::new(
                &[StatusCode::SERVICE_UNAVAILABLE],
                NonZeroUsize::MIN,
                Duration::from_secs(2),
            )?)
            .with_max_retries(Some(1)))
    }

    #[tokio::test(start_paused = true)]
    async fn denied_status_attempts_preserve_permission_for_an_eligible_retry()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut retries = ConnectionSetupRetryState::new(status_policy()?, Span::none());
        let mut replays = ReplayState::new(0);
        let response = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(())?;
        let budget = TimeoutBudget::new(RequestTimeouts::new())?;
        assert_eq!(
            begin_status_retry(
                &response,
                &Method::POST,
                &RequestBodySource::Absent,
                budget,
                &mut retries,
                &mut replays
            ),
            None
        );
        assert_eq!(
            begin_status_retry(
                &response,
                &Method::GET,
                &RequestBodySource::Streaming(None),
                budget,
                &mut retries,
                &mut replays
            ),
            None
        );
        let short = TimeoutBudget::new(RequestTimeouts::new().total(Duration::from_secs(1)))?;
        assert_eq!(
            begin_status_retry(
                &response,
                &Method::GET,
                &RequestBodySource::Absent,
                short,
                &mut retries,
                &mut replays
            ),
            None
        );
        assert!(retries.caller_retry_available());
        assert_eq!(
            begin_status_retry(
                &response,
                &Method::GET,
                &RequestBodySource::Absent,
                budget,
                &mut retries,
                &mut replays
            ),
            Some(Duration::from_secs(2))
        );
        assert!(!retries.caller_retry_available());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn denied_retry_after_does_not_spend_the_shared_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy = RetryPolicy::none()
            .with_status_retry(
                StatusRetry::new(
                    &[StatusCode::SERVICE_UNAVAILABLE],
                    NonZeroUsize::MIN,
                    Duration::ZERO,
                )?
                .honor_retry_after(Duration::from_secs(5)),
            )
            .with_max_retries(Some(1));
        let mut retries = ConnectionSetupRetryState::new(policy, Span::none());
        let mut replays = ReplayState::new(0);
        let response = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header("retry-after", "30")
            .body(())?;
        let budget = TimeoutBudget::new(RequestTimeouts::new())?;
        assert_eq!(
            begin_status_retry(
                &response,
                &Method::GET,
                &RequestBodySource::Absent,
                budget,
                &mut retries,
                &mut replays
            ),
            None
        );
        let response = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(())?;
        assert_eq!(
            begin_status_retry(
                &response,
                &Method::GET,
                &RequestBodySource::Absent,
                budget,
                &mut retries,
                &mut replays
            ),
            Some(Duration::ZERO)
        );
        Ok(())
    }

    #[test]
    fn a_reused_replay_exhausts_permission_for_http2_fallback() {
        let policy = RetryPolicy::none()
            .with_reused_connection_replay(true)
            .with_http2_fallback(true)
            .with_max_retries(Some(1));
        let mut retries = ConnectionSetupRetryState::new(policy, Span::none());
        let mut replays = ReplayState::new(0);
        let reused = RequestError::http2_stream(Http2Error::ReusedConnectionClosed);
        assert!(!begin_reused_connection_replay(
            &reused,
            &Method::POST,
            &RequestBodySource::Absent,
            &mut retries,
            &mut replays
        ));
        assert!(retries.caller_retry_available());
        assert!(begin_reused_connection_replay(
            &reused,
            &Method::GET,
            &RequestBodySource::Absent,
            &mut retries,
            &mut replays
        ));
        replays.start_hop();
        let setup = RequestError::timeout(TimeoutPhase::Connect, Some(HttpProtocol::Http3));
        assert!(!begin_http2_fallback(
            &setup,
            &Method::GET,
            &RequestBodySource::Absent,
            &mut retries,
            &mut replays
        ));
    }

    #[test]
    fn fallback_spends_one_token_and_cannot_replay_a_one_shot_body() {
        let policy = RetryPolicy::none()
            .with_http2_fallback(true)
            .with_max_retries(Some(1));
        let mut retries = ConnectionSetupRetryState::new(policy, Span::none());
        let mut replays = ReplayState::new(0);
        let error = RequestError::timeout(TimeoutPhase::Connect, Some(HttpProtocol::Http3));
        assert!(!begin_http2_fallback(
            &error,
            &Method::POST,
            &RequestBodySource::Streaming(None),
            &mut retries,
            &mut replays
        ));
        assert!(retries.caller_retry_available());
        assert!(begin_http2_fallback(
            &error,
            &Method::POST,
            &RequestBodySource::Absent,
            &mut retries,
            &mut replays
        ));
        assert!(!retries.caller_retry_available());
    }
}
