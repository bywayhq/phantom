use std::fmt;

use encoding_rs::{Decoder, DecoderResult, Encoding};
use http::HeaderMap;

use super::{TextError, declared_encoding};
use crate::ResponseReadErrorKind;

/// Incrementally decodes response text with Encoding Standard charset and BOM rules.
///
/// Enable the `charset` feature. Start at the first byte of the response body
/// after any enabled content decoding. The decoder retains only codec state
/// between calls and never replaces malformed sequences.
pub struct ResponseTextDecoder {
    decoder: Decoder,
    finished: bool,
}

impl fmt::Debug for ResponseTextDecoder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResponseTextDecoder")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl ResponseTextDecoder {
    /// Validate Content-Type and select its charset, defaulting to UTF-8.
    ///
    /// A Unicode BOM at the start of the body overrides this selection.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseReadErrorKind::InvalidContentType`] for malformed
    /// or duplicate metadata and [`ResponseReadErrorKind::UnsupportedCharset`]
    /// for unknown or replacement-encoding labels.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, ResponseReadErrorKind> {
        Self::from_response_headers(headers).map_err(|error| error.kind())
    }

    /// Decode a chunk under a per-call UTF-8 output byte limit.
    ///
    /// Incomplete characters are carried to the next chunk. Use `last` once
    /// validated EOF has been reached, supplying an empty chunk when necessary.
    ///
    /// # Errors
    ///
    /// Malformed input or calls after finalization return
    /// [`ResponseReadErrorKind::MalformedText`]. Exceeding the output bound or
    /// failing to allocate returns [`ResponseReadErrorKind::TextLimit`]. Any
    /// error ends decoding.
    pub fn decode(
        &mut self,
        input: &[u8],
        maximum_utf8_bytes: usize,
        last: bool,
    ) -> Result<String, ResponseReadErrorKind> {
        self.decode_chunk(input, maximum_utf8_bytes, last)
            .map_err(|error| error.kind())
    }

    pub(super) fn from_response_headers(headers: &HeaderMap) -> Result<Self, TextError> {
        declared_encoding(headers).map(Self::new)
    }

    pub(super) fn new(encoding: &'static Encoding) -> Self {
        Self {
            decoder: encoding.new_decoder(),
            finished: false,
        }
    }

    pub(super) fn decode_chunk(
        &mut self,
        input: &[u8],
        maximum_utf8_bytes: usize,
        last: bool,
    ) -> Result<String, TextError> {
        if self.finished {
            return Err(TextError::Malformed);
        }
        let result = decode(&mut self.decoder, input, maximum_utf8_bytes, last);
        self.finished = last || result.is_err();
        result
    }
}

fn decode(
    decoder: &mut Decoder,
    mut input: &[u8],
    maximum_utf8_bytes: usize,
    last: bool,
) -> Result<String, TextError> {
    let maximum = maximum_utf8_bytes.min(
        decoder
            .max_utf8_buffer_length_without_replacement(input.len())
            .ok_or(TextError::Limit)?,
    );
    let mut output = String::new();
    let mut scratch = [0_u8; 4096];
    loop {
        let (result, read, written) =
            decoder.decode_to_utf8_without_replacement(input, &mut scratch, last);
        if matches!(result, DecoderResult::Malformed(..)) {
            return Err(TextError::Malformed);
        }
        let required = output.len().checked_add(written).ok_or(TextError::Limit)?;
        if required > maximum {
            return Err(TextError::Limit);
        }
        let text = std::str::from_utf8(&scratch[..written]).map_err(|_| TextError::Malformed)?;
        if output.capacity() < required {
            let target = required
                .max(output.capacity().saturating_mul(2))
                .min(maximum);
            output
                .try_reserve_exact(target - output.len())
                .map_err(|_| TextError::Limit)?;
        }
        output.push_str(text);
        if matches!(result, DecoderResult::InputEmpty) {
            return Ok(output);
        }
        input = &input[read..];
    }
}
