//! Optional plaintext TCP ABI. All buffers are borrowed for one call.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

use super::Reply;
use crate::{error::Failure, operations::tcp_connector};

#[repr(C)]
#[derive(Default)]
struct Notice {
    kind: u64,
    connection: u64,
    ticket: u64,
    maximum: u64,
    observed: u64,
    host_length: u64,
    port: u64,
    length: u64,
}
#[repr(C)]
#[derive(Default)]
struct Cause {
    owner: u64,
    connection: u64,
    ticket: u64,
    kind: u64,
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

// SAFETY: Capability negotiation has no pointers.
#[unsafe(no_mangle)]
extern "C" fn phantom_go_tcp_version() -> u64 {
    1
}

// SAFETY: out is an aligned writable Reply for this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_tcp_new(maximum: u64, out: *mut Reply) -> u64 {
    if out.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        tcp_connector::create(
            usize::try_from(maximum).map_err(|_| Failure::new("invalid_tcp_concurrency"))?,
        )
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The writable output was checked above.
    unsafe {
        ptr::write(out, reply(result));
    }
    1
}

// SAFETY: out is an aligned writable Reply for this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_tcp_control(
    owner: u64,
    action: u64,
    ticket: u64,
    out: *mut Reply,
) -> u64 {
    if out.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let owner = match tcp_connector::provider(owner) {
            // Native client shutdown may finish the provider before the host
            // sends its own stop. Only graceful stop is idempotent here.
            Err(error) if action == 1 && error.kind == "tcp_connector_closed" => return Ok(0),
            result => result?,
        };
        match action {
            1 => {
                owner.stop(false);
                Ok(0)
            }
            2 => Ok(u64::from(owner.active(ticket))),
            3 => {
                owner.stop(true);
                Ok(0)
            }
            4 => {
                owner.closed(ticket)?;
                Ok(0)
            }
            _ => Err(Failure::new("invalid_tcp_operation")),
        }
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The writable output was checked above.
    unsafe {
        ptr::write(out, reply(result));
    }
    1
}

// SAFETY: outputs are disjoint aligned writable records; host/data each have
// exactly CREDIT writable bytes. No pointer is retained by any task.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_tcp_poll(
    owner: u64,
    out: *mut Notice,
    host: *mut u8,
    host_capacity: usize,
    data: *mut u8,
    data_capacity: usize,
    status: *mut Reply,
) -> u64 {
    if out.is_null()
        || status.is_null()
        || host.is_null()
        || data.is_null()
        || host_capacity != tcp_connector::CREDIT
        || data_capacity != tcp_connector::CREDIT
    {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let value = tcp_connector::provider(owner)?.poll();
        if value.host.len() > host_capacity || value.bytes.len() > data_capacity {
            return Err(Failure::new("tcp_limit"));
        }
        let notice = Notice {
            kind: value.kind,
            connection: value.connection,
            ticket: value.ticket,
            maximum: value.maximum as u64,
            observed: u64::from(value.observed),
            host_length: value.host.len() as u64,
            port: u64::from(value.port),
            length: value.bytes.len() as u64,
        };
        // SAFETY: Both lengths fit the exact validated caller-owned buffers.
        unsafe {
            ptr::copy_nonoverlapping(value.host.as_ptr(), host, value.host.len());
            ptr::copy_nonoverlapping(value.bytes.as_ptr(), data, value.bytes.len());
        }
        Ok(notice)
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    let (notice, result) = match result {
        Ok(value) => (value, Ok(0)),
        Err(error) => (Notice::default(), Err(error)),
    };
    // SAFETY: The caller supplies disjoint writable outputs checked above.
    unsafe {
        ptr::write(out, notice);
        ptr::write(status, reply(result));
    }
    1
}

// SAFETY: data is readable for length bytes for this call; status is disjoint
// writable storage. Read bytes are copied before returning, never retained.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_tcp_reply(
    owner: u64,
    connection: u64,
    ticket: u64,
    kind: u64,
    outcome: u64,
    count: u64,
    data: *const u8,
    length: usize,
    status: *mut Reply,
) -> u64 {
    if status.is_null() || length > tcp_connector::CREDIT || (length != 0 && data.is_null()) {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let owner = tcp_connector::provider(owner)?;
        if kind == 1 {
            if connection != ticket || length != 0 || count != 0 {
                return Err(Failure::new("invalid_tcp_reply"));
            }
            return owner.dial_reply(ticket, outcome).map(u64::from);
        }
        if !(3..=5).contains(&kind) || count > tcp_connector::CREDIT as u64 {
            return Err(Failure::new("invalid_tcp_reply"));
        }
        let bytes = if length == 0 {
            phantom::Bytes::new()
        } else {
            // SAFETY: The readable bounded byte slice was checked above.
            phantom::Bytes::copy_from_slice(unsafe { slice::from_raw_parts(data, length) })
        };
        owner
            .io_reply(connection, ticket, kind, outcome, count as usize, bytes)
            .map(u64::from)
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    // SAFETY: The writable status was checked above.
    unsafe {
        ptr::write(status, reply(result));
    }
    1
}

// SAFETY: out/status are disjoint writable aligned records for this call.
#[unsafe(no_mangle)]
unsafe extern "C" fn phantom_go_tcp_cause(
    operation: u64,
    report: u64,
    out: *mut Cause,
    status: *mut Reply,
) -> u64 {
    if out.is_null() || status.is_null() || report > 1 {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        tcp_connector::cause(operation, report != 0)
    }))
    .unwrap_or_else(|_| Err(Failure::new("internal")));
    let (cause, result) = match result {
        Ok(Some(value)) => {
            let (owner, connection, ticket, kind) = tcp_connector::identity(&value);
            (
                Cause {
                    owner,
                    connection,
                    ticket,
                    kind,
                },
                Ok(0),
            )
        }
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
