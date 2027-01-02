//! Redirect policy conversion for clients, requests, and EventSource.

use std::sync::Arc;

use napi::{Result, bindgen_prelude::BigInt};
use napi_derive::napi;

use super::positive_count;
use crate::{
    error::failure,
    header_hook::{HeaderHooks, redirect_error},
};

/// Explicit redirect following, normalized before asynchronous work.
#[derive(Debug)]
#[napi(object)]
pub struct RedirectPolicyOptions {
    /// None, limited, or a request-owned custom callback.
    pub mode: String,
    /// Positive hop bound for limited or custom following.
    pub maximum_hops: Option<BigInt>,
    /// Additional names stripped after the first cross-origin hop.
    pub credential_headers: Option<Vec<String>>,
}

impl RedirectPolicyOptions {
    pub(crate) fn policy(self) -> Result<phantom::RedirectPolicy> {
        self.policy_with_owner(None)
    }

    pub(crate) fn policy_with_owner(
        self,
        owner: Option<Arc<HeaderHooks>>,
    ) -> Result<phantom::RedirectPolicy> {
        let names = self.credential_headers.unwrap_or_default();
        if names.len() > 256 || names.iter().map(String::len).sum::<usize>() > 65536 {
            return Err(failure(
                "InputLimit",
                "redirect credential names exceed their input limit",
            ));
        }
        let names = names
            .iter()
            .map(|name| {
                http::header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    failure("InvalidArgument", "invalid redirect credential header name")
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let policy = match (self.mode.as_str(), self.maximum_hops) {
            ("none", None) => Ok(phantom::RedirectPolicy::none()),
            ("limited", Some(maximum)) => {
                Ok(phantom::RedirectPolicy::limited(positive_count(maximum)?))
            }
            ("custom", Some(maximum)) => Ok(phantom::RedirectPolicy::custom_async(
                positive_count(maximum)?,
                move |attempt| {
                    let owner = owner.clone();
                    Box::pin(async move {
                        match owner {
                            Some(owner) => owner.redirect(attempt).await,
                            None => Err(redirect_error()),
                        }
                    })
                },
            )),
            _ => Err(failure("InvalidArgument", "invalid redirect policy")),
        }?;
        // The Node API follows a downgrade when a policy follows redirects.
        Ok(policy.credential_headers(names).allow_https_downgrade())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_names_are_bounded_and_parsed_without_echoing_input() -> Result<()> {
        for names in [
            vec!["private invalid name".into()],
            vec![String::new()],
            vec!["x".repeat(65537)],
            vec!["x".into(); 257],
        ] {
            let options = RedirectPolicyOptions {
                mode: "none".into(),
                maximum_hops: None,
                credential_headers: Some(names),
            };
            let Err(error) = options.policy() else {
                return Err(failure("TestFailure", "invalid names must fail"));
            };
            assert!(!error.reason.contains("private"));
        }
        let options = RedirectPolicyOptions {
            mode: "none".into(),
            maximum_hops: None,
            credential_headers: Some(vec!["X-Api-Key".into()]),
        };
        assert_eq!(options.policy()?.max_hops(), None);
        Ok(())
    }
}
