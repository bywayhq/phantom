//! Browser-format `multipart/form-data` boundaries.
//!
//! The format follows the browser family of the client's catalog recipe.

use std::fmt::Write as _;

use phantom_profile::catalog::Browser;

/// The boundary generator of one client family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BoundaryFormat {
    /// Blink and WebKit: `----WebKitFormBoundary` and 16 characters.
    ///
    /// Chromium 159.0.8154.59,
    /// `third_party/blink/renderer/platform/network/form_data_encoder.cc`,
    /// `FormDataEncoder::GenerateUniqueBoundaryString`; WebKit
    /// `Source/WebCore/platform/network/FormDataBuilder.cpp`,
    /// `generateUniqueBoundaryString`. Chrome's captures show the format in
    /// `fixtures/lifecycle/chrome/156.0.8078.48/windows-11-26200/upload-h2.txt`.
    WebKit,
    /// Gecko: `----geckoformboundary` and two 64-bit numbers in hexadecimal.
    ///
    /// Firefox `FIREFOX_162_0_2_RELEASE`, `dom/html/HTMLFormSubmission.cpp`,
    /// the `FSMultipartFormData` constructor.
    Gecko,
    /// OkHttp: a random (version 4) UUID.
    ///
    /// OkHttp `parent-5.5.1`, `okhttp3/MultipartBody.kt`,
    /// `MultipartBody.Builder`'s default boundary.
    OkHttp,
}

impl BoundaryFormat {
    pub(crate) fn of(browser: Browser) -> Option<Self> {
        match browser {
            Browser::Chrome | Browser::Edge | Browser::Brave | Browser::Opera | Browser::Safari => {
                Some(Self::WebKit)
            }
            Browser::Firefox => Some(Self::Gecko),
            Browser::OkHttp => Some(Self::OkHttp),
            _ => None,
        }
    }

    /// Builds a boundary from bytes drawn by `random`.
    pub(crate) fn generate<E>(
        self,
        random: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<String, E> {
        let mut bytes = [0; 16];
        random(&mut bytes)?;
        Ok(match self {
            Self::WebKit => {
                // Both engines map six random bits through this 64-entry
                // table, in which `A` and `B` appear twice.
                const TABLE: &[u8; 64] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789AB";
                let mut boundary = String::from("----WebKitFormBoundary");
                boundary.extend(
                    bytes
                        .iter()
                        .map(|byte| char::from(TABLE[usize::from(byte & 0x3f)])),
                );
                boundary
            }
            Self::Gecko => {
                let number = u128::from_be_bytes(bytes);
                // Neither number is zero-padded.
                format!(
                    "----geckoformboundary{:x}{:x}",
                    (number >> 64) as u64,
                    number as u64
                )
            }
            Self::OkHttp => {
                bytes[6] = (bytes[6] & 0x0f) | 0x40;
                bytes[8] = (bytes[8] & 0x3f) | 0x80;
                let mut boundary = String::with_capacity(36);
                for (index, byte) in bytes.iter().enumerate() {
                    if matches!(index, 4 | 6 | 8 | 10) {
                        boundary.push('-');
                    }
                    // Writing to a `String` cannot fail.
                    let _ = write!(boundary, "{byte:02x}");
                }
                boundary
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::BoundaryFormat;

    fn with(format: BoundaryFormat, fill: &[u8; 16]) -> String {
        let generated = format.generate(|bytes| {
            bytes.copy_from_slice(fill);
            Ok::<_, Infallible>(())
        });
        match generated {
            Ok(boundary) => boundary,
        }
    }

    #[test]
    fn each_family_formats_the_drawn_bytes_as_its_source_does() {
        let mut bytes = [0; 16];
        for (byte, value) in bytes
            .iter_mut()
            .zip([0, 25, 26, 51, 52, 61, 62, 63, 64, 255, 1, 2, 3, 4, 5, 6])
        {
            *byte = value;
        }
        assert_eq!(
            with(BoundaryFormat::WebKit, &bytes),
            "----WebKitFormBoundaryAZaz09ABABBCDEFG"
        );
        assert_eq!(
            with(BoundaryFormat::Gecko, &bytes),
            "----geckoformboundary191a33343d3e3f40ff010203040506"
        );
        assert_eq!(
            with(BoundaryFormat::OkHttp, &[0xff; 16]),
            "ffffffff-ffff-4fff-bfff-ffffffffffff"
        );
    }

    #[test]
    fn gecko_numbers_are_not_padded() {
        let mut bytes = [0; 16];
        bytes[7] = 1;
        bytes[15] = 2;
        assert_eq!(
            with(BoundaryFormat::Gecko, &bytes),
            "----geckoformboundary12"
        );
    }
}
