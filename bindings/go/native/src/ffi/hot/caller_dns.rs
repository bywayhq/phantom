//! Optional typed caller DNS ABI; pointers are borrowed for this call only.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    time::Duration,
};

use super::Reply;
use crate::{error::Failure, operations::caller_dns};

#[repr(C)]
#[derive(Default)]
struct Notice {
    kind: u64,
    ticket: u64,
    host_length: u64,
    observed: u64,
    remaining: u64,
}
#[repr(C)]
struct Address {
    family: u64,
    bytes: [u8; 16],
}
#[repr(C)]
struct Answer {
    kind: u64,
    stamp: u64,
    ttl: u64,
    has_ttl: u64,
    addresses: *const Address,
    count: usize,
}
#[repr(C)]
#[derive(Default)]
struct Cause {
    owner: u64,
    ticket: u64,
}

// SAFETY: Capability negotiation has no pointers.
#[unsafe(no_mangle)]
extern "C" fn phantom_go_caller_dns_version() -> u64 {
    1
}

fn reply(result: Result<u64, Failure>) -> Reply {
    match result {
        Ok(operation) => Reply {
            operation,
            ..Reply::default()
        },
        Err(error) => Reply {
            error: error.into(),
            ..Reply::default()
        },
    }
}

// SAFETY: out is one aligned writable Reply for this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_caller_dns_clock(out: *mut Reply) -> u64 {
    if out.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(caller_dns::stamp))
        .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The caller supplies the output checked above.
    unsafe {
        ptr::write(out, reply(result));
    }
    1
}

// SAFETY: out is one aligned writable Reply for this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_caller_dns_new(timeout: u64, maximum: u64, out: *mut Reply) -> u64 {
    if out.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        caller_dns::create(
            Duration::from_nanos(timeout),
            usize::try_from(maximum).map_err(|_| Failure::new("invalid_dns_limits"))?,
        )
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The caller supplies the output checked above.
    unsafe {
        ptr::write(out, reply(result));
    }
    1
}

// SAFETY: out is one aligned writable Reply for this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_caller_dns_control(
    owner: u64,
    action: u64,
    ticket: u64,
    out: *mut Reply,
) -> u64 {
    if out.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let owner = caller_dns::provider(owner)?;
        match action {
            1 => {
                owner.stop();
                Ok(0)
            }
            2 => Ok(u64::from(owner.active(ticket))),
            3 => {
                owner.abort();
                Ok(0)
            }
            _ => Err(Failure::new("invalid_dns_operation")),
        }
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The caller supplies the output checked above.
    unsafe {
        ptr::write(out, reply(result));
    }
    1
}

// SAFETY: out/reply are disjoint writable records; host is writable for capacity
// bytes. No input or output pointer is retained.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_caller_dns_poll(
    owner: u64,
    out: *mut Notice,
    host: *mut u8,
    capacity: usize,
    status: *mut Reply,
) -> u64 {
    if out.is_null() || status.is_null() || host.is_null() || capacity != 253 {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let owner = caller_dns::provider(owner)?;
        let value = owner.poll();
        let mut notice = Notice::default();
        if let Some(value) = value {
            if value.host.len() > capacity {
                return Err(Failure::new("dns_limit"));
            }
            notice = Notice {
                kind: value.kind,
                ticket: value.ticket,
                host_length: value.host.len() as u64,
                observed: u64::from(value.observed),
                remaining: u64::try_from(owner.remaining(value.ticket).as_nanos())
                    .map_err(|_| Failure::new("invalid_dns_timeout"))?,
            };
            // SAFETY: The exact host capacity was checked above.
            unsafe {
                ptr::copy_nonoverlapping(value.host.as_ptr(), host, value.host.len());
            }
        }
        Ok(notice)
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    let (notice, result) = match result {
        Ok(notice) => (notice, Ok(0)),
        Err(error) => (Notice::default(), Err(error)),
    };
    // SAFETY: The caller supplies disjoint aligned writable outputs.
    unsafe {
        ptr::write(out, notice);
        ptr::write(status, reply(result));
    }
    1
}

unsafe fn answer(value: *const Answer) -> Result<phantom::AddressAnswer, Failure> {
    if value.is_null() {
        return Err(Failure::new("invalid_dns_answer"));
    }
    // SAFETY: Caller lends one aligned readable Answer.
    let value = unsafe { &*value };
    if value.has_ttl > 1 || value.count > 1024 || (value.count != 0 && value.addresses.is_null()) {
        return Err(Failure::new("dns_limit"));
    }
    let values = if value.count == 0 {
        &[][..]
    } else {
        // SAFETY: Count/null validated; caller lends that many aligned addresses.
        unsafe { slice::from_raw_parts(value.addresses, value.count) }
    };
    let addresses = values
        .iter()
        .map(|address| match address.family {
            4 if address.bytes[4..].iter().all(|byte| *byte == 0) => Ok(IpAddr::V4(Ipv4Addr::new(
                address.bytes[0],
                address.bytes[1],
                address.bytes[2],
                address.bytes[3],
            ))),
            6 => Ok(IpAddr::V6(Ipv6Addr::from(address.bytes))),
            _ => Err(Failure::new("invalid_dns_address")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    caller_dns::answer(
        value.kind,
        addresses,
        (value.has_ttl != 0).then(|| Duration::from_nanos(value.ttl)),
        value.stamp,
    )
}

// SAFETY: value is null or one readable Answer with call-scoped addresses;
// status is one writable Reply. All address bytes are copied before returning.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_caller_dns_reply(
    owner: u64,
    ticket: u64,
    outcome: u64,
    value: *const Answer,
    status: *mut Reply,
) -> u64 {
    if status.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let owner = caller_dns::provider(owner)?;
        let result = match outcome {
            0 => Ok(None),
            // SAFETY: answer validates and copies the borrowed descriptor.
            1 => Ok(Some(unsafe { answer(value)? })),
            2 => Err(()),
            _ => return Err(Failure::new("invalid_dns_operation")),
        };
        owner.reply(ticket, result).map(u64::from)
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: status is writable for the whole call.
    unsafe {
        ptr::write(status, reply(result));
    }
    1
}

// SAFETY: cause/status are disjoint aligned writable records for this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_caller_dns_cause(
    operation: u64,
    report: u64,
    out: *mut Cause,
    status: *mut Reply,
) -> u64 {
    if out.is_null() || status.is_null() || report > 1 {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        Ok(caller_dns::cause(operation, report != 0)?.map(|cause| caller_dns::identity(&cause)))
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    let (cause, result) = match result {
        Ok(Some((owner, ticket))) => (Cause { owner, ticket }, Ok(0)),
        Ok(None) => (Cause::default(), Ok(0)),
        Err(error) => (Cause::default(), Err(error)),
    };
    // SAFETY: The caller supplies disjoint writable outputs checked above.
    unsafe {
        ptr::write(out, cause);
        ptr::write(status, reply(result));
    }
    1
}
