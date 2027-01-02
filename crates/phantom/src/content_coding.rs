//! Streaming decoding of caller-advertised response content codings.
//!
//! Decoding is a facade body concern above every transport. It never adds,
//! removes, or reorders request fields: the caller's own ordered
//! `Accept-Encoding` fields decide which codings a response may use.

use std::error::Error as StdError;

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, Method, StatusCode, header};
use phantom_net::request::RequestHeader;

use crate::{HttpProtocol, RequestError};
use brotli_stream::BrotliDecoder;
use field::{ContentEncodingList, parse_accept_encoding, parse_content_encoding};
use gzip::GzipDecoder;
use inflate::DeflateDecoder;
use zstd_stream::ZstdDecoder;

pub(crate) use field::AdvertisedContentCodings;
#[cfg(feature = "fuzzing")]
pub use fuzzing::{FuzzContentDecode, fuzz_content_decode};

mod brotli_stream;
mod field;
#[cfg(feature = "fuzzing")]
mod fuzzing;
mod gzip;
mod inflate;
mod zstd_stream;

/// Largest decoded data frame yielded by a decoding response body.
const DECODED_FRAME_BYTES: usize = 16 * 1024;

/// Maximum reverse passes before no-output work returns to the body caller.
const MAXIMUM_PUMP_PASSES: usize = 8;

/// A response content coding Phantom can decode.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ContentCoding {
    /// `gzip` (and its `x-gzip` alias): one RFC 1952 member.
    Gzip,
    /// `deflate`: an RFC 1950 zlib stream, or a raw RFC 1951 stream when the
    /// body does not start with a zlib header.
    Deflate,
    /// `br`: one RFC 7932 Brotli stream.
    Brotli,
    /// `zstd`: RFC 8878 frames with at most an 8 MiB window (RFC 9659).
    Zstd,
}

impl ContentCoding {
    const ALL: [Self; 4] = [Self::Gzip, Self::Deflate, Self::Brotli, Self::Zstd];

    fn from_token(token: &str) -> Option<Self> {
        if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
            Some(Self::Gzip)
        } else if token.eq_ignore_ascii_case("deflate") {
            Some(Self::Deflate)
        } else if token.eq_ignore_ascii_case("br") {
            Some(Self::Brotli)
        } else if token.eq_ignore_ascii_case("zstd") {
            Some(Self::Zstd)
        } else {
            None
        }
    }
}

/// How response content codings are decoded.
///
/// Phantom decodes `gzip`, `deflate`, `br` and `zstd` response bodies by
/// default, for the codings the request's own ordered `Accept-Encoding` fields
/// advertise. It never adds or moves that field, so a request is
/// byte-identical whatever the policy. Response fields, including
/// `Content-Encoding` and `Content-Length`, remain the wire view.
///
/// Set the policy with
/// [`ClientBuilder::content_decoding`](crate::ClientBuilder::content_decoding)
/// or, for one request,
/// [`RequestBuilder::content_decoding`](crate::RequestBuilder::content_decoding).
///
/// | Policy | Decoded bytes | Unadvertised or unknown coding |
/// | --- | --- | --- |
/// | [`Self::automatic`] (default) | No cap of its own | Body returned as received |
/// | [`Self::advertised`] | Up to the given cap | Body fails |
/// | [`Self::none`] | Not decoded | Body returned as received |
///
/// # Examples
///
/// ```no_run
/// use phantom::{ContentDecoding, ResponseExt};
///
/// # async fn example(client: &phantom::Client) -> Result<(), Box<dyn std::error::Error>> {
/// // The compressed bytes, as the server sent them.
/// let response = client
///     .get("https://example.com/")?
///     .content_decoding(ContentDecoding::none())
///     .send()
///     .await?
///     .bytes()
///     .await?;
/// # drop(response);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ContentDecoding {
    mode: Mode,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Mode {
    #[default]
    Automatic,
    Off,
    Advertised(u64),
}

impl ContentDecoding {
    /// Decodes advertised codings. This is the default.
    ///
    /// Decoding has no total size cap of its own, so a streaming read or
    /// [`ResponseBody::collect_with_limit`](crate::ResponseBody::collect_with_limit)
    /// is bounded by what you keep or pass to it. The
    /// [`ResponseExt`](crate::ResponseExt) reading methods apply the response
    /// body limit to the decoded bytes. Each decoding step produces a bounded
    /// frame.
    ///
    /// A response whose `Content-Encoding` is malformed, unknown or not
    /// advertised by the request, and a `206 Partial Content` response, are
    /// returned as received;
    /// [`ResponseInfo::decoded_content_codings`](crate::ResponseInfo::decoded_content_codings)
    /// is then empty. Malformed data in an advertised coding fails the body.
    /// Bytes after the end of a gzip or deflate stream, including further
    /// gzip members, are discarded, as Chromium's `GzipSourceStream` does.
    #[must_use]
    pub const fn automatic() -> Self {
        Self {
            mode: Mode::Automatic,
        }
    }

    /// Returns response bodies exactly as received.
    #[must_use]
    pub const fn none() -> Self {
        Self { mode: Mode::Off }
    }

    /// Decodes strictly, with an explicit cap on decoded bytes.
    ///
    /// `maximum_decoded_bytes` is an inclusive cap on the decoded stream, and
    /// any value is accepted; `0` fails at the first decoded byte. Producing
    /// more fails the body with
    /// [`RequestErrorKind::ResponseBodyLimit`](crate::RequestErrorKind::ResponseBodyLimit)
    /// and cancels the incomplete response.
    ///
    /// A response may use only codings the request advertises. Any other
    /// coding, an unknown coding, `identity` mixed with a coding, more than
    /// three stacked codings, or malformed coded data fails the body with
    /// [`RequestErrorKind::ContentDecoding`](crate::RequestErrorKind::ContentDecoding).
    #[must_use]
    pub const fn advertised(maximum_decoded_bytes: u64) -> Self {
        Self {
            mode: Mode::Advertised(maximum_decoded_bytes),
        }
    }

    /// Returns the explicit cap of [`Self::advertised`], or `None` for the
    /// other policies.
    #[must_use]
    pub const fn maximum_decoded_bytes(self) -> Option<u64> {
        match self.mode {
            Mode::Advertised(maximum) => Some(maximum),
            Mode::Automatic | Mode::Off => None,
        }
    }

    pub(crate) const fn is_enabled(self) -> bool {
        !matches!(self.mode, Mode::Off)
    }

    /// Whether a response the policy cannot decode fails instead of passing
    /// through.
    pub(crate) const fn is_strict(self) -> bool {
        matches!(self.mode, Mode::Advertised(_))
    }
}

impl AdvertisedContentCodings {
    /// Reads the caller's ordered `Accept-Encoding` request fields.
    pub(crate) fn from_request_headers(headers: &[RequestHeader]) -> Result<Self, RequestError> {
        parse_accept_encoding(
            headers
                .iter()
                .filter(|header| header.name().eq_ignore_ascii_case("accept-encoding"))
                .map(RequestHeader::value),
        )
        .map_err(RequestError::invalid_accept_encoding)
    }
}

/// The final response's decoding decision.
pub(crate) enum ContentDecodingPlan {
    Passthrough,
    Decode(ContentDecoder, Box<[ContentCoding]>),
    Reject(RequestError),
}

/// Decides how the final response body is exposed.
///
/// Bodyless responses are never validated or decoded.
pub(crate) fn plan(
    policy: ContentDecoding,
    advertised: AdvertisedContentCodings,
    method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
    body_is_empty: bool,
    protocol: HttpProtocol,
) -> ContentDecodingPlan {
    let maximum_decoded_bytes = match policy.mode {
        Mode::Off => return ContentDecodingPlan::Passthrough,
        // A range of a coded representation does not decode on its own.
        Mode::Automatic if status == StatusCode::PARTIAL_CONTENT => {
            return ContentDecodingPlan::Passthrough;
        }
        // Streaming reads have no total cap. Reading methods apply the
        // response body limit as they collect.
        Mode::Automatic => u64::MAX,
        Mode::Advertised(maximum) => maximum,
    };
    if method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || body_is_empty
    {
        return ContentDecodingPlan::Passthrough;
    }
    let values = headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .map(http::HeaderValue::as_bytes);
    let codings = match parse_content_encoding(values) {
        Ok(ContentEncodingList::Identity) => return ContentDecodingPlan::Passthrough,
        Ok(ContentEncodingList::Codings(codings)) => codings,
        Err(_) if !policy.is_strict() => return ContentDecodingPlan::Passthrough,
        Err(message) => {
            return ContentDecodingPlan::Reject(RequestError::content_decoding(
                protocol, message, None,
            ));
        }
    };
    if codings.iter().any(|coding| !advertised.contains(*coding)) {
        if !policy.is_strict() {
            return ContentDecodingPlan::Passthrough;
        }
        return ContentDecodingPlan::Reject(RequestError::content_decoding(
            protocol,
            "response uses a content coding the request did not advertise",
            None,
        ));
    }
    match ContentDecoder::new(&codings, maximum_decoded_bytes, protocol) {
        Ok(mut decoder) => {
            if !policy.is_strict() {
                decoder.ignore_trailing_bytes();
            }
            ContentDecodingPlan::Decode(decoder, codings.into_boxed_slice())
        }
        Err(error) => ContentDecodingPlan::Reject(error),
    }
}

/// Result of driving a [`ContentDecoder`] as far as its buffered input allows.
#[derive(Debug)]
pub(crate) enum Pump {
    /// One decoded data frame of at most [`DECODED_FRAME_BYTES`].
    Data(Bytes),
    /// Every buffered byte is consumed; the next wire frame is needed.
    NeedInput,
    /// This pump reached its work quota; resume without supplying input.
    Yield,
    /// The wire body ended and every stage completed.
    Finished,
}

/// Bounded pipeline of decoding stages, applied in reverse application order.
pub(crate) struct ContentDecoder {
    protocol: HttpProtocol,
    stages: Vec<Stage>,
    /// `buffers[index]` holds output of `stages[index]` awaiting `stages[index + 1]`.
    buffers: Vec<StageBuffer>,
    wire: Bytes,
    wire_ended: bool,
    decoded_bytes: u64,
    maximum_decoded_bytes: u64,
}

impl ContentDecoder {
    fn new(
        codings: &[ContentCoding],
        maximum_decoded_bytes: u64,
        protocol: HttpProtocol,
    ) -> Result<Self, RequestError> {
        let stages = codings
            .iter()
            .rev()
            .map(|coding| Stage::new(*coding))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.into_request_error(protocol))?;
        let buffers = (1..stages.len()).map(|_| StageBuffer::new()).collect();
        Ok(Self {
            protocol,
            stages,
            buffers,
            wire: Bytes::new(),
            wire_ended: false,
            decoded_bytes: 0,
            maximum_decoded_bytes,
        })
    }

    /// Discards bytes after the end of a gzip member or deflate stream, as
    /// browsers do, instead of failing.
    fn ignore_trailing_bytes(&mut self) {
        for stage in &mut self.stages {
            match stage {
                Stage::Gzip(decoder) => decoder.ignore_trailing_bytes(),
                Stage::Deflate(decoder) => decoder.ignore_trailing_bytes(),
                Stage::Brotli(_) | Stage::Zstd(_) => {}
            }
        }
    }

    /// Sets a wire frame on a new decoder or after [`Pump::NeedInput`].
    pub(crate) fn push(&mut self, data: Bytes) {
        self.wire = data;
    }

    /// Records that the wire body has no further data.
    pub(crate) fn end_input(&mut self) {
        self.wire_ended = true;
    }

    /// Reports completion without driving another decoding step.
    pub(crate) fn is_finished(&self) -> bool {
        self.wire_ended
            && self.wire.is_empty()
            && self.buffers.iter().all(StageBuffer::is_empty)
            && self.stages.iter().all(Stage::is_complete)
    }

    /// Runs bounded reverse passes into at most one bounded data frame.
    pub(crate) fn pump(&mut self) -> Result<Pump, RequestError> {
        let remaining = self
            .maximum_decoded_bytes
            .saturating_sub(self.decoded_bytes);
        // One byte past the cap is enough to observe an over-limit stream.
        let capacity = usize::try_from(remaining.saturating_add(1))
            .map_or(DECODED_FRAME_BYTES, |bound| bound.min(DECODED_FRAME_BYTES));
        let mut output = BytesMut::zeroed(capacity);
        let mut written = 0;

        for pass in 0..MAXIMUM_PUMP_PASSES {
            let mut progressed = false;
            for index in (0..self.stages.len()).rev() {
                let (stage_progressed, produced) = self
                    .run_stage(index, &mut output[written..])
                    .map_err(|error| error.into_request_error(self.protocol))?;
                progressed |= stage_progressed;
                written += produced;
            }
            if written == capacity || !progressed {
                break;
            }

            if pass + 1 == MAXIMUM_PUMP_PASSES && written == 0 {
                return Ok(if self.is_finished() {
                    Pump::Finished
                } else {
                    Pump::Yield
                });
            }
        }

        if written > 0 {
            self.decoded_bytes = self
                .decoded_bytes
                .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
            if self.decoded_bytes > self.maximum_decoded_bytes {
                return Err(RequestError::decoded_body_limit(self.protocol));
            }
            output.truncate(written);
            return Ok(Pump::Data(output.freeze()));
        }
        if !self.wire.is_empty() || self.buffers.iter().any(|buffer| !buffer.is_empty()) {
            return Err(RequestError::content_decoding(
                self.protocol,
                "content decoder stopped making progress",
                None,
            ));
        }
        if !self.wire_ended {
            return Ok(Pump::NeedInput);
        }
        if self.stages.iter().all(Stage::is_complete) {
            Ok(Pump::Finished)
        } else {
            Err(RequestError::content_decoding(
                self.protocol,
                "content-coded response ended before its stream completed",
                None,
            ))
        }
    }

    /// Runs one stage step and returns `(progressed, produced_into_final_output)`.
    fn run_stage(
        &mut self,
        index: usize,
        final_output: &mut [u8],
    ) -> Result<(bool, usize), StageError> {
        let last = index + 1 == self.stages.len();
        let (before, after) = self.buffers.split_at_mut(index);
        let input: &[u8] = match index
            .checked_sub(1)
            .and_then(|previous| before.get(previous))
        {
            Some(buffer) => buffer.pending(),
            None => &self.wire,
        };
        // Optional headers and skippable frames can consume without output.
        let input = &input[..input.len().min(DECODED_FRAME_BYTES)];
        let output: &mut [u8] = if last {
            final_output
        } else {
            let Some(buffer) = after.first_mut() else {
                return Ok((false, 0));
            };
            if !buffer.is_empty() {
                return Ok((false, 0));
            }
            buffer.reset();
            &mut buffer.bytes
        };
        if output.is_empty() {
            return Ok((false, 0));
        }
        let Some(stage) = self.stages.get_mut(index) else {
            return Ok((false, 0));
        };
        let step = stage.decode(input, output)?;

        match index
            .checked_sub(1)
            .and_then(|previous| self.buffers.get_mut(previous))
        {
            Some(buffer) => buffer.start += step.consumed,
            None => self.wire.advance(step.consumed),
        }
        if !last && let Some(buffer) = self.buffers.get_mut(index) {
            buffer.end = step.produced;
        }
        let progressed = step.consumed > 0 || step.produced > 0;
        Ok((progressed, if last { step.produced } else { 0 }))
    }
}

struct StageBuffer {
    bytes: Box<[u8]>,
    start: usize,
    end: usize,
}

impl StageBuffer {
    fn new() -> Self {
        Self {
            bytes: vec![0; DECODED_FRAME_BYTES].into_boxed_slice(),
            start: 0,
            end: 0,
        }
    }

    fn pending(&self) -> &[u8] {
        self.bytes.get(self.start..self.end).unwrap_or_default()
    }

    const fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    fn reset(&mut self) {
        self.start = 0;
        self.end = 0;
    }
}

enum Stage {
    Gzip(Box<GzipDecoder>),
    Deflate(DeflateDecoder),
    Brotli(BrotliDecoder),
    Zstd(Box<ZstdDecoder>),
}

impl Stage {
    fn new(coding: ContentCoding) -> Result<Self, StageError> {
        Ok(match coding {
            ContentCoding::Gzip => Self::Gzip(Box::new(GzipDecoder::new())),
            ContentCoding::Deflate => Self::Deflate(DeflateDecoder::new()),
            ContentCoding::Brotli => Self::Brotli(BrotliDecoder::new()),
            ContentCoding::Zstd => Self::Zstd(Box::new(ZstdDecoder::new()?)),
        })
    }

    fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<Step, StageError> {
        match self {
            Self::Gzip(decoder) => decoder.decode(input, output),
            Self::Deflate(decoder) => decoder.decode(input, output),
            Self::Brotli(decoder) => decoder.decode(input, output),
            Self::Zstd(decoder) => decoder.decode(input, output),
        }
    }

    fn is_complete(&self) -> bool {
        match self {
            Self::Gzip(decoder) => decoder.is_complete(),
            Self::Deflate(decoder) => decoder.is_complete(),
            Self::Brotli(decoder) => decoder.is_complete(),
            Self::Zstd(decoder) => decoder.is_complete(),
        }
    }
}

/// Bytes one stage step read from its input and wrote to its output.
#[derive(Clone, Copy, Debug)]
struct Step {
    consumed: usize,
    produced: usize,
}

impl Step {
    const fn new(consumed: usize, produced: usize) -> Self {
        Self { consumed, produced }
    }
}

/// Failure of one decoding stage before protocol attribution.
#[derive(Debug)]
struct StageError {
    message: &'static str,
    source: Option<Box<dyn StdError + Send + Sync>>,
}

impl StageError {
    const fn new(message: &'static str) -> Self {
        Self {
            message,
            source: None,
        }
    }

    fn with_source(message: &'static str, source: impl StdError + Send + Sync + 'static) -> Self {
        Self {
            message,
            source: Some(Box::new(source)),
        }
    }

    fn into_request_error(self, protocol: HttpProtocol) -> RequestError {
        RequestError::content_decoding(protocol, self.message, self.source)
    }
}

#[cfg(test)]
mod tests;
