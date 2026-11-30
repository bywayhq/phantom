//! Per-source redirect policy without changing the original opening descriptor.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

use super::{Span, event_source, event_source_header, text};
use crate::{error::Failure, operations, policy};

#[repr(C)]
struct Options {
    maximum: u64,
    credentials: *const Span,
    credential_count: usize,
    headers: u64,
    phases: u64,
    callback: u64,
}

// SAFETY: Pointer-free capability negotiation.
#[unsafe(no_mangle)]
extern "C" fn phantom_go_event_source_redirect_version() -> u64 {
    1
}

unsafe fn policy(value: &Options) -> Result<policy::RedirectPolicy, Failure> {
    if value.credential_count > 256
        || (value.credential_count != 0 && value.credentials.is_null())
        || value.headers > 256
        || value.phases > 7
        || value.callback > 1
        || (value.callback != 0 && value.maximum == 0)
    {
        return Err(Failure::new("invalid_redirect_policy"));
    }
    let credentials = if value.credential_count == 0 {
        &[]
    } else {
        // SAFETY: The caller lends this bounded aligned span array for the call.
        unsafe { slice::from_raw_parts(value.credentials, value.credential_count) }
    };
    let mut remaining = 65536;
    let credential_headers = credentials
        .iter()
        .map(|span| {
            // SAFETY: text bounds and copies each borrowed span before admission.
            unsafe { text(*span, &mut remaining) }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(policy::RedirectPolicy {
        maximum_hops: value.maximum,
        credential_headers,
    })
}

// SAFETY: Opening, options and nested spans are call-scoped readable storage;
// reply is aligned writable storage. All input is copied before admission.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_event_source_redirect_open(
    value: *const event_source::Opening,
    options: *const Options,
    reply: *mut event_source_header::OpenReply,
) -> u64 {
    if value.is_null() || options.is_null() || reply.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: The caller lends both aligned descriptors and their nested spans.
        let (mut opening, options, policy) = unsafe {
            let options = &*options;
            let policy = policy(options)?;
            (event_source::opening(&*value)?, options, policy)
        };
        opening.redirect_policy = Some(policy);
        opening.redirect_callback = options.callback != 0;
        operations::event_source::open_with_logical_hooks(
            opening,
            options.headers as usize,
            options.phases as u8,
        )
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The caller lends one aligned writable result.
    unsafe {
        ptr::write(reply, event_source_header::open_reply(result));
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Options {
        Options {
            maximum: 0,
            credentials: ptr::null(),
            credential_count: 0,
            headers: 0,
            phases: 0,
            callback: 0,
        }
    }

    #[test]
    fn source_redirect_descriptor_rejects_invalid_and_unbounded_input() {
        assert_eq!(size_of::<Options>(), 48);
        let mut value = options();
        value.credential_count = 1;
        assert_eq!(
            // SAFETY: Nonempty null input is rejected before dereferencing it.
            unsafe { policy(&value) }.err().map(|e| e.kind),
            Some("invalid_redirect_policy")
        );
        value.credential_count = 0;
        value.callback = 1;
        assert_eq!(
            // SAFETY: The empty input array is never dereferenced.
            unsafe { policy(&value) }.err().map(|e| e.kind),
            Some("invalid_redirect_policy")
        );
        value.callback = 0;
        value.credential_count = 257;
        assert_eq!(
            // SAFETY: Excess count is rejected before dereferencing it.
            unsafe { policy(&value) }.err().map(|e| e.kind),
            Some("invalid_redirect_policy")
        );
    }

    #[test]
    fn source_redirect_descriptor_copies_names_and_retains_explicit_none() -> Result<(), Failure> {
        let none = options();
        // SAFETY: The empty array is never dereferenced.
        assert_eq!(unsafe { policy(&none)? }.core()?.max_hops(), None);
        let mut name = b"x-secret".to_vec();
        let spans = [Span {
            pointer: name.as_ptr(),
            length: name.len(),
        }];
        let value = Options {
            maximum: 2,
            credentials: spans.as_ptr(),
            credential_count: 1,
            ..options()
        };
        // SAFETY: Names and descriptors remain readable throughout the decode.
        let copied = unsafe { policy(&value)? };
        name.fill(0);
        assert_eq!(copied.credential_headers, ["x-secret"]);
        assert_eq!(
            copied.core()?.max_hops().map(std::num::NonZeroUsize::get),
            Some(2)
        );
        Ok(())
    }
}
