use std::{fmt, sync::Arc};

/// Shared connector configuration identity, optionally bound to a certificate chain.
#[derive(Clone, Default)]
pub(crate) struct ConnectionIdentity(Arc<Identity>);

#[derive(Default)]
enum Identity {
    #[default]
    Base,
    ClientCertificate {
        base: Arc<Self>,
        fingerprint: [u8; 32],
    },
}

impl ConnectionIdentity {
    pub(crate) fn reconfigure(&mut self) {
        let mut updated = Self::default();
        if let Identity::ClientCertificate { fingerprint, .. } = self.0.as_ref() {
            updated.set_client_certificate(*fingerprint);
        }
        *self = updated;
    }

    pub(crate) fn set_client_certificate(&mut self, fingerprint: [u8; 32]) {
        let base = match self.0.as_ref() {
            Identity::Base => &self.0,
            Identity::ClientCertificate { base, .. } => base,
        };
        self.0 = Arc::new(Identity::ClientCertificate {
            base: Arc::clone(base),
            fingerprint,
        });
    }
}

impl PartialEq for ConnectionIdentity {
    fn eq(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.0, &other.0) {
            return true;
        }
        match (self.0.as_ref(), other.0.as_ref()) {
            (
                Identity::ClientCertificate { base, fingerprint },
                Identity::ClientCertificate {
                    base: other_base,
                    fingerprint: other_fingerprint,
                },
            ) => *fingerprint == *other_fingerprint && Arc::ptr_eq(base, other_base),
            _ => false,
        }
    }
}

impl Eq for ConnectionIdentity {}

impl fmt::Debug for ConnectionIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionIdentity")
    }
}
