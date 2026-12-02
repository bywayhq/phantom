//! Typed DNS answers and a provider-owned mailbox on the registering Env.

use std::{fmt, net::IpAddr, sync::Arc, time::Duration};

use napi::{
    Env, JsString, Result, Status,
    bindgen_prelude::{Array, AsyncBlock, AsyncBlockBuilder, BigInt, Function, Unknown},
    threadsafe_function::ThreadsafeFunctionCallMode,
};
use napi_derive::napi;
use phantom::{AddressAnswer, AddressNegativeKind};

use crate::{error::failure, resolver::Owner};

/// An immutable answer whose core monotonic lifetime starts at construction.
#[napi]
pub struct NativeDnsAnswer {
    pub(crate) answer: AddressAnswer,
}
impl fmt::Debug for NativeDnsAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeDnsAnswer{[redacted]}")
    }
}

pub(crate) fn duration(milliseconds: f64, positive: bool) -> Result<Duration> {
    if !milliseconds.is_finite() || milliseconds < 0.0 || (positive && milliseconds == 0.0) {
        return Err(failure(
            "InvalidArgument",
            "DNS duration must be finite and in range",
        ));
    }
    let duration = Duration::try_from_secs_f64(milliseconds / 1000.0)
        .map_err(|_| failure("InvalidArgument", "DNS duration is out of range"))?;
    if positive && duration.is_zero() {
        return Err(failure("InvalidArgument", "DNS timeout must be positive"));
    }
    Ok(duration)
}

/// Validates counts and UTF-8 lengths before copying IP literals.
#[napi]
pub fn dns_answer_positive(addresses: Array<'_>, ttl_ms: f64) -> Result<NativeDnsAnswer> {
    if addresses.len() == 0 || addresses.len() > 1024 {
        return Err(failure("InputLimit", "DNS answer needs 1..1024 addresses"));
    }
    let ttl = duration(ttl_ms, false)?;
    let mut remaining: usize = 65536;
    let mut copied = Vec::with_capacity(addresses.len() as usize);
    for index in 0..addresses.len() {
        let address: JsString<'_> = addresses
            .get(index)?
            .ok_or_else(|| failure("InvalidArgument", "DNS address is absent"))?;
        remaining = remaining
            .checked_sub(address.utf8_len()?)
            .ok_or_else(|| failure("InputLimit", "DNS answer exceeds its text limit"))?;
        let address = address.into_utf8()?;
        copied.push(address.as_str()?.parse::<IpAddr>().map_err(|_| {
            failure(
                "InvalidArgument",
                &format!("DNS address {index} must be an IP literal"),
            )
        })?);
    }
    AddressAnswer::positive(copied, ttl)
        .map(|answer| NativeDnsAnswer { answer })
        .map_err(|_| failure("InvalidArgument", "positive DNS answer is empty"))
}

/// A complete NXDOMAIN or NODATA answer; no synthetic host exception.
#[napi]
pub fn dns_answer_negative(kind: JsString<'_>, ttl_ms: Option<f64>) -> Result<NativeDnsAnswer> {
    if kind.utf8_len()? > 8 {
        return Err(failure("InvalidArgument", "invalid negative DNS kind"));
    }
    let kind = kind.into_utf8()?;
    let kind = match kind.as_str()? {
        "nxdomain" => AddressNegativeKind::NxDomain,
        "no_data" => AddressNegativeKind::NoData,
        _ => return Err(failure("InvalidArgument", "invalid negative DNS kind")),
    };
    let ttl = ttl_ms.map(|value| duration(value, false)).transpose()?;
    Ok(NativeDnsAnswer {
        answer: AddressAnswer::negative(kind, ttl),
    })
}

/// One admitted lookup; identities are private to the owning provider.
#[napi(object, object_from_js = false)]
pub struct DnsLookup {
    /// Provider-local identity used to return this lookup's answer.
    pub ticket: BigInt,
    /// Hostname requested by the core resolver.
    pub host: String,
}
impl fmt::Debug for DnsLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsLookup").finish_non_exhaustive()
    }
}

/// Native-only provider custody; all JS work runs in the facade pump.
#[napi]
#[derive(Debug)]
pub struct NativeDnsResolver {
    pub(crate) owner: Arc<Owner>,
}
impl Drop for NativeDnsResolver {
    fn drop(&mut self) {
        self.owner.abandon();
    }
}
fn ticket(value: BigInt) -> Result<u64> {
    match (value.sign_bit, value.words.as_slice()) {
        (false, [value]) if *value != 0 => Ok(*value),
        _ => Err(failure("InvalidArgument", "invalid DNS lookup identity")),
    }
}
#[napi]
impl NativeDnsResolver {
    /// Installs an unreferenced, single-slot notification for queued lookups.
    #[napi]
    pub fn subscribe(&self, on_ready: Function<'_, (), ()>) -> Result<()> {
        let ready = on_ready
            .build_threadsafe_function::<()>()
            .weak::<true>()
            .max_queue_size::<1>()
            .build()?;
        self.owner.subscribe(move || {
            // A queued notification already covers the current work.
            matches!(
                ready.call((), ThreadsafeFunctionCallMode::NonBlocking),
                Status::Ok | Status::QueueFull
            )
        })
    }

    /// Claims one bounded lookup for dispatch on the JavaScript thread.
    #[napi]
    #[must_use]
    pub fn take(&self) -> Option<DnsLookup> {
        self.owner.take().map(|call| DnsLookup {
            ticket: BigInt::from(call.ticket),
            host: call.host,
        })
    }

    /// Checks liveness before queued metadata reaches user code.
    #[napi]
    pub fn is_active(&self, value: BigInt) -> Result<bool> {
        Ok(self.owner.active(ticket(value)?))
    }
    /// Signals cancellation independently of actual callback completion.
    #[napi]
    pub fn cancelled(&self, env: Env, value: BigInt) -> Result<AsyncBlock<()>> {
        let value = ticket(value)?;
        let owner = Arc::clone(&self.owner);
        AsyncBlockBuilder::new(async move {
            owner.cancelled(value).await;
            Ok(())
        })
        .build(&env)
    }
    /// Clones an already validated answer without refreshing its lifetime.
    #[napi]
    pub fn complete(&self, value: BigInt, answer: &NativeDnsAnswer) -> Result<()> {
        self.owner.complete(ticket(value)?, answer.answer.clone())
    }
    /// Retains the exact thrown value without formatting or coercion.
    #[napi]
    pub fn fail(&self, value: BigInt, original: Unknown<'_>) -> Result<bool> {
        self.owner.fail(
            ticket(value)?,
            napi::Error::from_unknown_without_coercion(original),
        )
    }
    /// Reports only whether the fixed retained cleanup cause was exposed.
    #[napi]
    pub fn was_reported(&self, value: BigInt) -> Result<bool> {
        Ok(self.owner.reported(ticket(value)?))
    }
    /// Releases the fixed cleanup status after public close reporting.
    #[napi]
    pub fn acknowledge(&self, value: BigInt) -> Result<()> {
        self.owner.acknowledge(ticket(value)?);
        Ok(())
    }
    /// Returns custody when user dispatch never started.
    #[napi]
    pub fn discard(&self, value: BigInt) -> Result<()> {
        self.owner.discard(ticket(value)?);
        Ok(())
    }
    /// Stops admission and signals active callbacks, without claiming exit.
    #[napi]
    pub fn stop(&self) {
        self.owner.stop();
    }
    /// Joins actual host handback under one caller-selected close budget.
    #[napi]
    pub fn close(&self, env: Env, timeout_ms: f64) -> Result<AsyncBlock<()>> {
        let timeout = duration(timeout_ms, false)?;
        let deadline = std::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| failure("InvalidArgument", "DNS close deadline is out of range"))?;
        self.owner.stop();
        let owner = Arc::clone(&self.owner);
        AsyncBlockBuilder::new(async move { owner.close(deadline).await }).build(&env)
    }
}
