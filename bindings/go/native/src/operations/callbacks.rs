use std::sync::Arc;

use phantom::Bytes;
use tokio::sync::oneshot;

use super::{
    CallbackCall, CallbackInvocation, CallbackReply, Completed, Completion, Global, MAX_METADATA,
    Queued, State, global,
};
use crate::{
    client::Header,
    error::Failure,
    header_hook::{self, HostFailure},
};

impl State {
    pub(super) fn callback_invocation(
        &self,
        operation: u64,
        ticket: u64,
    ) -> Result<&CallbackInvocation, Failure> {
        self.operations
            .get(&operation)
            .and_then(|op| op.callback_call.as_ref())
            .filter(|call| call.ticket == ticket)
            .map(|call| &call.invocation)
            .ok_or_else(|| Failure::new("header_hook_closed"))
    }

    fn queue_callback(
        &mut self,
        operation: u64,
        invocation: CallbackInvocation,
        reply: oneshot::Sender<Result<CallbackReply, HostFailure>>,
    ) -> Result<u64, HostFailure> {
        let ticket = self.id().map_err(|_| HostFailure)?;
        let progress = match &invocation {
            CallbackInvocation::Header(_) => Completed::HeaderHook(ticket),
            CallbackInvocation::Redirect(_) => Completed::RedirectHook(ticket),
            CallbackInvocation::Logical(_) => Completed::LogicalHook(ticket),
        };
        let op = self.operations.get_mut(&operation).ok_or(HostFailure)?;
        op.callback_call = Some(CallbackCall {
            ticket,
            invocation,
            reply: Some(reply),
            host_owned: false,
        });
        self.ready.push_back(Queued {
            operation,
            completion: Completion {
                operation,
                result: Ok(progress),
                data: Bytes::new(),
            },
        });
        Ok(ticket)
    }
}

impl Global {
    pub(super) async fn invoke_callback(
        &'static self,
        operation: u64,
        invocation: CallbackInvocation,
    ) -> Result<CallbackReply, HostFailure> {
        let (sender, receiver) = oneshot::channel();
        let ticket = loop {
            let settled = self.settled.notified();
            tokio::pin!(settled);
            {
                let mut state = self.lock();
                let op = state.operations.get(&operation).ok_or(HostFailure)?;
                if state.failed || op.abandoned || op.finished {
                    return Err(HostFailure);
                }
                // A timeout can start the logical error hook before Go returns the prior ticket.
                let waiting_for_host = matches!(invocation, CallbackInvocation::Logical(_))
                    && op
                        .callback_call
                        .as_ref()
                        .is_some_and(|call| call.host_owned);
                if !waiting_for_host {
                    break state.queue_callback(operation, invocation, sender)?;
                }
                settled.as_mut().enable();
            }
            settled.await;
        };
        self.ready.notify_one();
        let _wait = CallbackWait {
            global: self,
            operation,
            ticket,
        };
        receiver.await.map_err(|_| HostFailure)?
    }
}

struct CallbackWait {
    global: &'static Global,
    operation: u64,
    ticket: u64,
}

impl Drop for CallbackWait {
    fn drop(&mut self) {
        if let Some(call) = self
            .global
            .lock()
            .operations
            .get_mut(&self.operation)
            .and_then(|operation| operation.callback_call.as_mut())
            .filter(|call| call.ticket == self.ticket)
        {
            call.reply.take();
        }
    }
}

impl Global {
    pub(super) async fn header_hook(
        &'static self,
        operation: u64,
        index: usize,
        context: &mut phantom::HeaderHookContext<'_>,
    ) -> Result<(), phantom::HeaderHookError> {
        let failure = || phantom::HeaderHookError::new(HostFailure);
        let method = context.method().to_string();
        let uri = context.uri().to_string();
        let headers: Vec<_> = context
            .headers()
            .iter()
            .map(|header| Header {
                name: header.name().to_owned(),
                value: header.value().to_vec(),
                sensitive: header.is_sensitive(),
            })
            .collect();
        let size = headers
            .iter()
            .fold(method.len().saturating_add(uri.len()), |size, header| {
                size.saturating_add(40)
                    .saturating_add(header.name.len())
                    .saturating_add(header.value.len())
            });
        if size > MAX_METADATA || headers.len() > MAX_METADATA / 40 {
            return Err(failure());
        }
        let invocation = Arc::new(header_hook::Invocation {
            index,
            method,
            uri,
            headers,
        });
        let reply = self
            .invoke_callback(operation, CallbackInvocation::Header(invocation))
            .await
            .map_err(phantom::HeaderHookError::new)?;
        let CallbackReply::Header(edits) = reply else {
            return Err(failure());
        };
        for edit in edits {
            edit.apply(context)?;
        }
        Ok(())
    }
}

pub(crate) fn header_invocation(
    operation: u64,
    ticket: u64,
) -> Result<Arc<header_hook::Invocation>, Failure> {
    match global()?.lock().callback_invocation(operation, ticket)? {
        CallbackInvocation::Header(invocation) => Ok(Arc::clone(invocation)),
        _ => Err(Failure::new("header_hook_closed")),
    }
}

pub(crate) fn reply_header_hook(
    operation: u64,
    ticket: u64,
    outcome: u64,
    edits: Vec<header_hook::Edit>,
) -> Result<(), Failure> {
    global()?.reply_header_hook(operation, ticket, outcome, edits)
}

impl Global {
    pub(super) async fn redirect_hook(
        &'static self,
        operation: u64,
        attempt: &phantom::RedirectAttempt<'_>,
    ) -> Result<phantom::RedirectDecision, phantom::RedirectCallbackError> {
        let failure = || phantom::RedirectCallbackError::new(HostFailure);
        let size = [
            attempt.from_url().as_str(),
            attempt.to_url().as_str(),
            attempt.method().as_str(),
            attempt.next_method().as_str(),
        ]
        .iter()
        .try_fold(0_usize, |size, value| size.checked_add(value.len()));
        if size.is_none_or(|size| size > MAX_METADATA) {
            return Err(failure());
        }
        let invocation = Arc::new(crate::redirect_hook::Invocation {
            from: attempt.from_url().to_string(),
            to: attempt.to_url().to_string(),
            method: attempt.method().to_string(),
            next_method: attempt.next_method().to_string(),
            status: attempt.status().as_u16(),
            hop: attempt.hop(),
        });
        let reply = self
            .invoke_callback(operation, CallbackInvocation::Redirect(invocation))
            .await
            .map_err(phantom::RedirectCallbackError::new)?;
        let CallbackReply::Redirect(decision) = reply else {
            return Err(failure());
        };
        Ok(decision)
    }

    pub(super) fn reply_header_hook(
        &self,
        operation: u64,
        ticket: u64,
        outcome: u64,
        edits: Vec<header_hook::Edit>,
    ) -> Result<(), Failure> {
        self.reply_callback(operation, ticket, outcome, CallbackReply::Header(edits))
    }

    pub(super) fn reply_callback(
        &self,
        operation: u64,
        ticket: u64,
        outcome: u64,
        reply: CallbackReply,
    ) -> Result<(), Failure> {
        let mut state = self.lock();
        let op = state
            .operations
            .get_mut(&operation)
            .ok_or_else(|| Failure::new("header_hook_closed"))?;
        let call = op
            .callback_call
            .as_mut()
            .filter(|call| call.ticket == ticket && call.host_owned)
            .ok_or_else(|| Failure::new("header_hook_closed"))?;
        if !matches!(
            (&call.invocation, &reply),
            (CallbackInvocation::Header(_), CallbackReply::Header(_))
                | (CallbackInvocation::Redirect(_), CallbackReply::Redirect(_))
                | (CallbackInvocation::Logical(_), CallbackReply::Logical)
        ) {
            return Err(Failure::new("header_hook_closed"));
        }
        call.host_owned = false;
        let sender = call.reply.take();
        let closed = sender.is_none() || op.finished || op.abandoned;
        if let Some(sender) = sender {
            // The request can expire between taking this sender and delivering edits.
            let _ = sender.send(if outcome == 0 {
                Ok(reply)
            } else {
                Err(HostFailure)
            });
        }
        if op.abandoned && op.finished {
            state.operations.remove(&operation);
            state.ready.retain(|entry| entry.operation != operation);
        }
        self.settled.notify_waiters();
        if closed && outcome != 2 {
            Err(Failure::new("header_hook_closed"))
        } else {
            Ok(())
        }
    }
}

pub(crate) fn redirect_invocation(
    operation: u64,
    ticket: u64,
) -> Result<Arc<crate::redirect_hook::Invocation>, Failure> {
    match global()?.lock().callback_invocation(operation, ticket)? {
        CallbackInvocation::Redirect(invocation) => Ok(Arc::clone(invocation)),
        _ => Err(Failure::new("header_hook_closed")),
    }
}

pub(crate) fn reply_redirect_hook(
    operation: u64,
    ticket: u64,
    outcome: u64,
    decision: phantom::RedirectDecision,
) -> Result<(), Failure> {
    global()?.reply_callback(
        operation,
        ticket,
        outcome,
        CallbackReply::Redirect(decision),
    )
}
