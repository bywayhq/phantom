//! Reusable native clients and environment ownership.

use std::sync::{
    Arc, Mutex, PoisonError, Weak,
    atomic::{AtomicBool, Ordering},
};

use napi::{Env, Result};
use phantom::{Client, HttpProxy, Route, SessionSharing, Socks4Proxy, Socks5Proxy};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{error::failure, ffi::ClientOptions, profile::ProfileState, response::Exchange};

const MAXIMUM_CLIENTS_PER_ENV: usize = 128;

pub(crate) struct ClientTls {
    pub(crate) roots: crate::tls::Roots,
    pub(crate) pins: crate::tls::ServerPins,
    pub(crate) certificates: crate::client_certificate::Certificates,
}

#[derive(Debug, Default)]
pub(crate) struct Environment {
    closed: AtomicBool,
    clients: Mutex<Vec<Weak<ClientState>>>,
    resolvers: Mutex<Vec<Weak<crate::resolver::Owner>>>,
}

impl Environment {
    pub(crate) fn register_resolver(&self, owner: &Arc<crate::resolver::Owner>) -> Result<()> {
        let mut resolvers = self
            .resolvers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return Err(failure("ClientClosed", "Node environment is closed"));
        }
        resolvers.retain(|owner| owner.strong_count() != 0);
        resolvers.push(Arc::downgrade(owner));
        Ok(())
    }
    fn register(
        &self,
        client: &Arc<ClientState>,
        restore_source: Option<&ClientState>,
    ) -> Result<()> {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return Err(failure("ClientClosed", "Node environment is closed"));
        }

        clients.retain(|client| {
            client.upgrade().is_some_and(|client| {
                // A closed template may hand its slot to its own completed restore.
                let finishing = usize::from(
                    restore_source.is_some_and(|source| std::ptr::eq(source, client.as_ref())),
                );
                !client.is_closed() || !client.is_quiescent(finishing)
            })
        });
        if clients.len() >= MAXIMUM_CLIENTS_PER_ENV {
            return Err(failure(
                "Capacity",
                "too many clients in this Node environment",
            ));
        }

        clients.push(Arc::downgrade(client));
        Ok(())
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let clients = {
            let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *clients)
        };

        for client in clients.into_iter().filter_map(|client| client.upgrade()) {
            client.close();
        }
        let resolvers = std::mem::take(
            &mut *self
                .resolvers
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for owner in resolvers.into_iter().filter_map(|owner| owner.upgrade()) {
            owner.stop();
        }
    }
}

#[derive(Debug)]
pub(crate) struct ClientState {
    pub(crate) core: Client,
    pub(crate) profile: Arc<ProfileState>,
    pub(crate) admission: Arc<Semaphore>,
    pub(crate) timeouts: phantom::RequestTimeouts,
    pub(crate) custom_redirect: bool,
    resolver: Option<Arc<crate::resolver::Owner>>,
    maximum: usize,
    shutdown_pending: AtomicBool,
    closed: AtomicBool,
    aborted: AtomicBool,
    exchanges: Mutex<Vec<Weak<Exchange>>>,
    sockets: Mutex<Vec<Weak<crate::websocket::Socket>>>,
    event_sources: Mutex<Vec<Weak<crate::event_source::Source>>>,
}

impl ClientState {
    fn new(
        core: Client,
        profile: Arc<ProfileState>,
        maximum: usize,
        timeouts: phantom::RequestTimeouts,
        custom_redirect: bool,
        resolver: Option<Arc<crate::resolver::Owner>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            core,
            profile,
            admission: Arc::new(Semaphore::new(maximum)),
            timeouts,
            custom_redirect,
            resolver,
            maximum,
            shutdown_pending: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            exchanges: Mutex::new(Vec::new()),
            sockets: Mutex::new(Vec::new()),
            event_sources: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn fork(
        &self,
        sharing: SessionSharing,
        environment: &Environment,
    ) -> Result<Arc<Self>> {
        let state = self.with_core(self.core.fork(sharing), environment)?;
        environment.register(&state, None)?;
        Ok(state)
    }

    fn with_core(&self, core: Client, environment: &Environment) -> Result<Arc<Self>> {
        if let Some(resolver) = &self.resolver {
            resolver.check_environment(environment)?;
        }
        Ok(Self::new(
            core,
            Arc::clone(&self.profile),
            self.maximum,
            self.timeouts,
            self.custom_redirect,
            self.resolver.clone(),
        ))
    }

    pub(crate) fn build(
        mut options: ClientOptions,
        profile: Arc<ProfileState>,
        ClientTls {
            roots,
            pins,
            certificates,
        }: ClientTls,
        env: &Env,
        environment: &Environment,
        caller_resolver: Option<Arc<crate::resolver::Owner>>,
    ) -> Result<Arc<Self>> {
        let maximum = options.maximum_active_requests.unwrap_or(32);
        if !(1..=1024).contains(&maximum) {
            return Err(failure(
                "InvalidConfiguration",
                "maximumActiveRequests must be 1..1024",
            ));
        }

        let settings = profile.for_client(options.default_context.as_deref())?;
        let resolver = options
            .network
            .as_mut()
            .and_then(|network| network.dns.take())
            .map(|dns| crate::ffi::dns_resolver(env, &settings, dns))
            .transpose()?;
        if caller_resolver.is_some() && resolver.is_some() {
            return Err(failure("InvalidConfiguration", "choose one DNS resolver"));
        }
        if let Some(owner) = &caller_resolver {
            owner.check_environment(environment)?;
        }
        let resolver = caller_resolver
            .as_ref()
            .map(|owner| owner.resolver())
            .or(resolver);
        let profile_dns_cache = settings.dns_cache().copied();
        let mut builder = Client::builder(settings).route(route(
            &options.route,
            options.proxy.as_deref(),
            options.proxy_username.as_deref(),
            options.proxy_password.as_deref(),
            options.proxy_user_id.as_deref(),
        )?);

        if let Some(resolver) = resolver {
            builder = builder.dns_resolver(resolver);
        }

        if let Some(network) = options.network {
            builder = crate::network::apply(builder, network, profile_dns_cache)?;
        }
        if let Some(pool) = options.pool {
            builder = crate::pool::apply(builder, pool)?;
        }
        let custom_redirect = options
            .redirect_policy
            .as_ref()
            .is_some_and(|policy| policy.mode == "custom");
        if let Some(policy) = options.redirect_policy {
            builder = builder.redirect_policy(policy.policy()?);
        }
        if let Some(policy) = options.retry_policy {
            builder = builder.retry_policy(crate::retry::policy(policy)?);
        }
        if options.cookies.unwrap_or(false) {
            builder = builder.cookies();
        }

        for root in roots.origin {
            builder = builder.add_root_certificate_der(root);
        }
        for root in roots.proxy {
            builder = builder.add_proxy_root_certificate_der(root);
        }

        if let Some(pins) = pins.origin {
            builder = builder.server_spki_pins(pins);
        }
        if let Some(pins) = pins.proxy {
            builder = builder.proxy_server_spki_pins(pins);
        }

        if let Some(certificate) = certificates.default {
            builder = builder.client_certificate(certificate);
        }
        for (origin, certificate) in certificates.origins {
            builder = builder.client_certificate_for(&origin, certificate);
        }

        if let Some(url) = options.base_url {
            builder = builder.base_url(&url).map_err(|_| {
                failure(
                    "InvalidConfiguration",
                    "baseUrl must be a supported absolute HTTP URL",
                )
            })?;
        }

        let timeouts = options
            .timeouts
            .unwrap_or_default()
            .overrides()?
            .resolve(phantom::RequestTimeouts::new());
        builder = builder.request_timeouts(timeouts);
        let core = builder
            .build()
            .map_err(crate::client_certificate::build_error)?;

        let state = Self::new(
            core,
            profile,
            maximum as usize,
            timeouts,
            custom_redirect,
            caller_resolver,
        );
        environment.register(&state, None)?;
        Ok(state)
    }

    pub(crate) fn register(&self, exchange: &Arc<Exchange>) -> Result<()> {
        self.check_open()?;
        self.register_admitted(exchange)
    }

    /// Transfers an existing admission from a WebSocket opening to its response.
    pub(crate) fn register_admitted(&self, exchange: &Arc<Exchange>) -> Result<()> {
        let mut exchanges = self
            .exchanges
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.aborted.load(Ordering::Acquire) {
            return Err(failure("Cancelled", "client work was aborted"));
        }

        exchanges.retain(|entry| entry.upgrade().is_some_and(|entry| entry.is_active()));
        exchanges.push(Arc::downgrade(exchange));
        Ok(())
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn register_socket(&self, socket: &Arc<crate::websocket::Socket>) -> Result<()> {
        let mut sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
        self.check_open()?;

        sockets.retain(|socket| socket.upgrade().is_some_and(|socket| socket.is_active()));
        sockets.push(Arc::downgrade(socket));
        Ok(())
    }

    pub(crate) fn check_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(failure("ClientClosed", "client is closed"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn register_event_source(
        &self,
        source: &Arc<crate::event_source::Source>,
    ) -> Result<()> {
        let mut sources = self
            .event_sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.check_open()?;
        sources.retain(|source| source.upgrade().is_some_and(|source| source.is_active()));
        sources.push(Arc::downgrade(source));
        Ok(())
    }

    fn is_quiescent(&self, finishing: usize) -> bool {
        self.admission.available_permits() + finishing == self.maximum
            && !self.shutdown_pending.load(Ordering::Acquire)
    }

    pub(crate) fn checkpoint(self: &Arc<Self>) -> Result<Checkpoint> {
        let check_shutdown = || {
            if self.shutdown_pending.load(Ordering::Acquire) {
                Err(failure(
                    "ShutdownInProgress",
                    "client shutdown is already pending",
                ))
            } else {
                Ok(())
            }
        };
        check_shutdown()?;
        let permit = Arc::clone(&self.admission).try_acquire_owned();
        check_shutdown()?;
        let permit = permit.map_err(|_| failure("Capacity", "client has no free request slots"))?;
        Ok(Checkpoint {
            owner: Arc::clone(self),
            _permit: permit,
        })
    }

    pub(crate) fn shutdown(self: &Arc<Self>) -> Result<Shutdown> {
        self.shutdown_pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| failure("ShutdownInProgress", "client shutdown is already pending"))?;
        Ok(Shutdown(Arc::clone(self)))
    }

    pub(crate) fn close_admission(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) async fn drain(&self) -> Result<()> {
        // Binding admission includes setup that has not entered the core yet.
        let permits = u32::try_from(self.maximum)
            .map_err(|_| failure("Internal", "client admission limit exceeds u32"))?;
        let _admission = Arc::clone(&self.admission)
            .acquire_many_owned(permits)
            .await
            .map_err(|_| failure("ClientClosed", "client admission is unavailable"))?;
        self.core.shutdown().await;
        Ok(())
    }

    pub(crate) fn close(&self) {
        self.close_admission();
        self.aborted.store(true, Ordering::Release);
        let sources = {
            let mut sources = self
                .event_sources
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *sources)
        };
        for source in sources.into_iter().filter_map(|source| source.upgrade()) {
            source.close();
        }
        let sockets = {
            let mut sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *sockets)
        };

        for socket in sockets.into_iter().filter_map(|socket| socket.upgrade()) {
            socket.abort();
        }

        let exchanges = {
            let mut exchanges = self
                .exchanges
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *exchanges)
        };

        for exchange in exchanges.into_iter().filter_map(|entry| entry.upgrade()) {
            exchange.cancel();
        }
    }
}

pub(crate) fn route(
    kind: &str,
    proxy: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    user_id: Option<&str>,
) -> Result<Route> {
    let socks4 = kind == "proxy"
        && proxy.is_some_and(|uri| uri.starts_with("socks4://") || uri.starts_with("socks4a://"));
    if socks4 && (username.is_some() || password.is_some()) {
        return Err(failure(
            "InvalidProxy",
            "SOCKS4 uses proxyUserId and does not support password credentials",
        ));
    }

    if user_id.is_some() && !socks4 {
        return Err(failure(
            "InvalidProxy",
            "proxyUserId requires a SOCKS4 or SOCKS4a proxy",
        ));
    }

    if username.is_some() != password.is_some() || (kind == "direct" && username.is_some()) {
        return Err(failure(
            "InvalidProxy",
            "proxy credentials require a proxy and both username and password",
        ));
    }

    match (kind, proxy) {
        ("direct", None) => Ok(Route::direct()),
        ("proxy", Some(uri)) if uri.starts_with("http://") || uri.starts_with("https://") => {
            let mut proxy = HttpProxy::new(uri)
                .map_err(|_| failure("InvalidProxy", "invalid HTTP proxy configuration"))?;
            if let (Some(username), Some(password)) = (username, password) {
                proxy = proxy
                    .with_basic_auth(username, password)
                    .map_err(|_| failure("InvalidProxy", "invalid HTTP proxy credentials"))?;
            }
            Ok(Route::http_proxy(proxy))
        }
        ("proxy", Some(uri)) if uri.starts_with("socks5://") || uri.starts_with("socks5h://") => {
            let mut proxy = Socks5Proxy::new(uri)
                .map_err(|_| failure("InvalidProxy", "invalid SOCKS5 proxy configuration"))?;
            if let (Some(username), Some(password)) = (username, password) {
                proxy = proxy
                    .with_username_password(username, password)
                    .map_err(|_| failure("InvalidProxy", "invalid SOCKS5 proxy credentials"))?;
            }
            Ok(Route::socks5(proxy))
        }
        ("proxy", Some(uri)) if socks4 => {
            let mut proxy = Socks4Proxy::new(uri)
                .map_err(|_| failure("InvalidProxy", "invalid SOCKS4 proxy configuration"))?;
            if let Some(user_id) = user_id {
                proxy = proxy
                    .with_user_id(user_id)
                    .map_err(|_| failure("InvalidProxy", "invalid SOCKS4 user ID"))?;
            }
            Ok(Route::socks4(proxy))
        }
        _ => Err(failure(
            "InvalidProxy",
            "choose direct without a proxy, or an explicit HTTP/SOCKS proxy URI",
        )),
    }
}

impl Drop for ClientState {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) struct Checkpoint {
    owner: Arc<ClientState>,
    _permit: OwnedSemaphorePermit,
}

impl Checkpoint {
    pub(crate) async fn run<T: Send + 'static>(
        self,
        work: impl FnOnce(&Client) -> Result<T> + Send + 'static,
    ) -> Result<(Self, T)> {
        // The blocking worker owns admission until it exits, even if the waiter drops.
        tokio::task::spawn_blocking(move || {
            let result = work(&self.owner.core)?;
            Ok((self, result))
        })
        .await
        .map_err(|_| crate::session::failure("backend"))?
    }

    pub(crate) fn register_restored(
        self,
        core: Client,
        environment: &Environment,
    ) -> Result<Arc<ClientState>> {
        let state = self.owner.with_core(core, environment)?;
        environment.register(&state, Some(&self.owner))?;
        Ok(state)
    }
}

pub(crate) struct Shutdown(Arc<ClientState>);

impl Drop for Shutdown {
    fn drop(&mut self) {
        self.0.shutdown_pending.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
        time::Duration,
    };

    use tokio::sync::oneshot;

    use super::*;
    use crate::response::Pending;

    fn test_client_core() -> Result<(Client, Arc<ProfileState>)> {
        let identifier = if cfg!(windows) {
            "chrome/154.0.8037.97/windows-11-26200/r1"
        } else if cfg!(target_os = "macos") {
            "chrome/154.0.8037.95/macos-15.5-arm64/r1"
        } else {
            "chrome/154.0.8037.57/android-17-pixel7-emulator/r1"
        };
        let profile = ProfileState::catalog(identifier, None)?;
        let core = Client::builder(profile.settings.clone())
            .route(Route::direct())
            .build()
            .map_err(|_| failure("TestProfile", "client could not be built"))?;
        Ok((core, profile))
    }

    #[test]
    fn socks4_routes_preserve_dns_mode_and_bound_redacted_user_ids() -> Result<()> {
        for (scheme, mode) in [
            ("socks4", phantom::Socks4DnsMode::Local),
            ("socks4a", phantom::Socks4DnsMode::Remote),
        ] {
            for user_id in [None, Some(""), Some("private-user")] {
                let value = route(
                    "proxy",
                    Some(&format!("{scheme}://127.0.0.1:1080")),
                    None,
                    None,
                    user_id,
                )?;
                assert!(!format!("{value:?}").contains("private-user"));
                let Route::Socks4(proxy) = value else {
                    return Err(failure("TestRoute", "SOCKS4 route was not retained"));
                };
                assert_eq!(proxy.dns_mode(), mode);
            }
        }
        let maximum = format!("{}a", "é".repeat(127));
        assert!(
            route(
                "proxy",
                Some("socks4a://127.0.0.1:1080"),
                None,
                None,
                Some(&maximum)
            )
            .is_ok()
        );
        for value in ["private\0user".to_owned(), "é".repeat(128)] {
            let error = route(
                "proxy",
                Some("socks4a://127.0.0.1:1080"),
                None,
                None,
                Some(&value),
            )
            .err()
            .ok_or_else(|| failure("TestRoute", "invalid user ID accepted"))?;
            assert!(error.reason.contains("PHANTOM:InvalidProxy:"));
            assert!(!error.reason.contains(&value));
        }
        Ok(())
    }

    #[test]
    fn socks4_passwords_and_user_ids_on_other_routes_are_rejected() {
        for (username, password) in [
            (Some("private-user"), None),
            (None, Some("private-password")),
            (Some("private-user"), Some("private-password")),
        ] {
            assert!(
                route(
                    "proxy",
                    Some("socks4://127.0.0.1:1080"),
                    username,
                    password,
                    None
                )
                .is_err()
            );
        }
        for (kind, uri) in [
            ("direct", None),
            ("proxy", Some("http://127.0.0.1:8080")),
            ("proxy", Some("socks5://127.0.0.1:1080")),
        ] {
            assert!(route(kind, uri, None, None, Some("private-user")).is_err());
        }
        for uri in [
            "socks4://private-user@127.0.0.1:1080",
            "socks4a://127.0.0.1:1080/private",
            "socks4://127.0.0.1:1080/?private=1",
        ] {
            assert!(route("proxy", Some(uri), None, None, None).is_err());
        }
    }
    #[test]
    fn closed_clients_stay_registered_until_owned_setup_and_shutdown_settle() -> Result<()> {
        let (core, profile) = test_client_core()?;
        let state = || {
            ClientState::new(
                core.clone(),
                Arc::clone(&profile),
                1,
                phantom::RequestTimeouts::new(),
                false,
                None,
            )
        };
        let environment = Environment::default();
        let mut pending = Vec::new();
        for _ in 0..MAXIMUM_CLIENTS_PER_ENV {
            let client = state();
            let exchange = Exchange::new();
            let permit = Arc::clone(&client.admission)
                .try_acquire_owned()
                .map_err(|_| failure("TestAdmission", "admission failed"))?;
            exchange.claim(permit, None)?;
            let guard = Pending::new(Arc::clone(&exchange), Arc::clone(&client));
            client.register(&exchange)?;
            environment.register(&client, None)?;
            client.close();
            pending.push(guard);
        }
        let replacement = state();
        assert!(environment.register(&replacement, None).is_err());
        pending.clear();
        environment.register(&replacement, None)?;
        let shutdown = replacement.shutdown()?;
        replacement.close();
        assert!(!replacement.is_quiescent(0));
        assert!(replacement.shutdown().is_err());
        drop(shutdown);
        assert!(replacement.is_quiescent(0));
        Ok(())
    }

    #[tokio::test]
    async fn abandoned_checkpoint_work_still_blocks_shutdown_and_uses_admission() -> Result<()> {
        let (core, profile) = test_client_core()?;
        let client = ClientState::new(
            core,
            profile,
            1,
            phantom::RequestTimeouts::new(),
            false,
            None,
        );
        let (started, running) = oneshot::channel();
        let (release, held) = oneshot::channel();
        let waiter = tokio::spawn(client.checkpoint()?.run(move |_| {
            started
                .send(())
                .map_err(|()| failure("TestCheckpoint", "start receiver was dropped"))?;
            held.blocking_recv()
                .map_err(|_| failure("TestCheckpoint", "release sender was dropped"))
        }));
        running
            .await
            .map_err(|_| failure("TestCheckpoint", "worker did not start"))?;
        waiter.abort();
        assert!(waiter.await.err().is_some_and(|error| error.is_cancelled()));
        assert!(Arc::strong_count(&client) > 1);

        {
            let _shutdown = client.shutdown()?;
            client.close_admission();
            assert!(
                client.checkpoint().err().is_some_and(|error| {
                    error.reason.starts_with("PHANTOM:ShutdownInProgress:")
                })
            );
            assert!(
                tokio::time::timeout(Duration::ZERO, client.drain())
                    .await
                    .is_err()
            );
        }
        assert!(!client.is_quiescent(0));
        assert!(
            client
                .checkpoint()
                .err()
                .is_some_and(|error| { error.reason.starts_with("PHANTOM:Capacity:") })
        );

        {
            let _shutdown = client.shutdown()?;
            let mut drain = std::pin::pin!(client.drain());
            assert!(
                poll_fn(|context| Poll::Ready(drain.as_mut().poll(context).is_pending())).await
            );
            release
                .send(())
                .map_err(|()| failure("TestCheckpoint", "worker stopped before release"))?;
            drain.await?;
        }
        assert!(client.is_closed());
        assert!(client.is_quiescent(0));
        assert!(client.checkpoint().is_ok());
        Ok(())
    }

    #[test]
    fn restore_can_take_a_closed_template_slot_once_other_work_settles() -> Result<()> {
        let (core, profile) = test_client_core()?;
        let create = || {
            ClientState::new(
                core.clone(),
                Arc::clone(&profile),
                2,
                phantom::RequestTimeouts::new(),
                false,
                None,
            )
        };
        let environment = Environment::default();
        let source = create();
        environment.register(&source, None)?;
        let mut other_clients = Vec::new();
        for _ in 1..MAXIMUM_CLIENTS_PER_ENV {
            let client = create();
            environment.register(&client, None)?;
            other_clients.push(client);
        }

        source.close();
        let other_work = source.checkpoint()?;
        let rejected = source
            .checkpoint()?
            .register_restored(core.fork(SessionSharing::none()), &environment)
            .err();
        assert!(rejected.is_some_and(|error| error.reason.starts_with("PHANTOM:Capacity:")));
        drop(other_work);

        let restored = source
            .checkpoint()?
            .register_restored(core.fork(SessionSharing::none()), &environment)?;
        assert!(!restored.is_closed());
        assert!(environment.register(&create(), None).is_err());

        let checkpoint = restored.checkpoint()?;
        environment.close();
        let rejected = checkpoint
            .register_restored(core.fork(SessionSharing::none()), &environment)
            .err();
        assert!(rejected.is_some_and(|error| error.reason.starts_with("PHANTOM:ClientClosed:")));
        Ok(())
    }

    #[test]
    fn aborting_a_socket_releases_the_last_client_owner_without_deadlocking() -> Result<()> {
        let identifier = if cfg!(windows) {
            "chrome/154.0.8037.97/windows-11-26200/r1"
        } else if cfg!(target_os = "macos") {
            "chrome/154.0.8037.95/macos-15.5-arm64/r1"
        } else {
            "chrome/154.0.8037.57/android-17-pixel7-emulator/r1"
        };
        let profile = ProfileState::catalog(identifier, None)?;
        let core = Client::builder(profile.settings.clone())
            .build()
            .map_err(|_| failure("TestProfile", "client could not be built"))?;
        let admission = Arc::new(Semaphore::new(1));
        let client = Arc::new(ClientState {
            core,
            profile,
            admission: Arc::clone(&admission),
            timeouts: phantom::RequestTimeouts::new(),
            custom_redirect: false,
            resolver: None,
            maximum: 1,
            shutdown_pending: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            exchanges: Mutex::new(Vec::new()),
            sockets: Mutex::new(Vec::new()),
            event_sources: Mutex::new(Vec::new()),
        });
        let socket = crate::websocket::Socket::new();
        let permit = Arc::clone(&admission)
            .try_acquire_owned()
            .map_err(|_| failure("TestAdmission", "initial admission failed"))?;
        drop(socket.claim(permit, Arc::clone(&client))?);
        client.register_socket(&socket)?;
        let weak = Arc::downgrade(&client);
        drop(client);

        let (finished, completion) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            socket.abort();
            finished
                .send(())
                .map_err(|_| failure("TestSocket", "abort completion receiver was dropped"))
        });
        completion
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| failure("TestSocket", "abort did not release the last client owner"))?;
        worker
            .join()
            .map_err(|_| failure("TestSocket", "abort thread panicked"))??;

        assert!(weak.upgrade().is_none());
        assert_eq!(admission.available_permits(), 1);
        Ok(())
    }
}
