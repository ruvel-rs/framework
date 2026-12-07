use std::env;
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, lookup_host};

use crate::constants::{KEEP_ALIVE_TIMEOUT_SECS, LISTEN_BACKLOG};
use crate::container::Container;
#[cfg(feature = "db")]
use crate::database::{DatabaseManager, DatabaseServiceProvider};
use crate::events::EventServiceProvider;
use crate::foundation::Scheduler;
use crate::foundation::configuration::ApplicationBuilder;
use crate::http::{Kernel, server::Server};
use crate::routing::{Router, RoutingServiceProvider};
use crate::support::{LogServiceProvider, ServiceProvider};

pub struct Application {
    pub version: &'static str,
    pub container: Container,
    pub scheduler: Scheduler,
    pub providers: Vec<Box<dyn ServiceProvider>>,
    booted: bool,
    /// Used to enable or disable TCP_NODELAY on accepted sockets.
    tcp_no_delay: bool,
    /// Idle timeout for keep-alive connections (`Duration::ZERO` disables it).
    keep_alive_timeout: Duration,
    #[cfg(feature = "tls")]
    tls_config: Option<crate::http::TlsConfig>,
}

impl Default for Application {
    fn default() -> Self {
        Self::new("")
    }
}

impl Application {
    pub fn new(_base_path: &str) -> Self {
        let mut app = Self {
            version: "0.22.0", // x-release-please-version
            container: Container::new(),
            providers: Vec::new(),
            scheduler: Scheduler::default(),
            booted: false,
            tcp_no_delay: true,
            keep_alive_timeout: Duration::from_secs(KEEP_ALIVE_TIMEOUT_SECS as u64),
            #[cfg(feature = "tls")]
            tls_config: None,
        };

        app.register_base_bindings();
        app.register_base_service_providers();
        app.register_core_container_aliases();

        app
    }

    /// Register the basic bindings into the container.
    pub fn register_base_bindings(&mut self) {
        // Resolve the live container handle without creating an Arc reference cycle.
        self.container.bind(|c: &Container| c.clone());
    }

    /// Register the base service providers for the application.
    pub fn register_base_service_providers(&mut self) {
        self.register_provider(EventServiceProvider);
        self.register_provider(LogServiceProvider);
        self.register_provider(RoutingServiceProvider);

        #[cfg(feature = "db")]
        {
            let db_provider = Box::new(DatabaseServiceProvider);
            // Synchronously initialize the database service provider bindings into container
            let db_manager = Arc::new(DatabaseManager::new());
            DatabaseManager::register_global(Arc::clone(&db_manager));
            self.container.instance((*db_manager).clone());
            self.providers.push(db_provider);
        }
    }

    /// Register the core class aliases in the container.
    pub fn register_core_container_aliases(&mut self) {
        self.container.alias::<Container>("app");
        #[cfg(feature = "db")]
        self.container.alias::<DatabaseManager>("db");
        self.container.alias::<Router>("router");
        self.container.alias::<Kernel>("kernel");
    }

    /// Configure the application and register default kernels.
    pub fn configure(base_path: &str) -> ApplicationBuilder {
        ApplicationBuilder::new(Self::new(base_path)).with_kernels()
    }

    /// Register a boxed service provider with the application, invoking `register`
    /// immediately (and `boot` immediately if the application has already booted).
    pub(crate) fn register_boxed_provider(
        &mut self,
        provider: Box<dyn ServiceProvider>,
    ) -> &mut Self {
        // 1. Run the register method immediately upon binding
        provider.register(&mut self.container);

        // 2. If the application is already booted, boot this provider immediately
        if self.booted {
            let kernel = self
                .make::<Kernel>()
                .expect("Kernel not found in container");
            let mut router_clone = (*kernel.get_router()).clone();
            provider.boot(&self.container, &mut router_clone);
            let final_router = Arc::new(router_clone);
            kernel.set_router(Arc::clone(&final_router));
            self.container.instance_arc(final_router);
        }

        self.providers.push(provider);

        self
    }

    /// Register a service provider with the application.
    /// This immediately calls the provider's `register` method.
    pub fn register_provider<P: ServiceProvider + 'static>(&mut self, provider: P) -> &mut Self {
        self.register_boxed_provider(Box::new(provider))
    }

    pub fn set_tcp_no_delay(&mut self, delay: bool) -> &mut Self {
        self.tcp_no_delay = delay;

        self
    }

    /// Set the idle timeout for keep-alive connections (`Duration::ZERO` disables it).
    pub fn set_keep_alive_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.keep_alive_timeout = timeout;

        self
    }

    #[cfg(feature = "tls")]
    /// Configure native TLS for the application server.
    pub fn set_tls_config(&mut self, config: crate::http::TlsConfig) -> &mut Self {
        self.tls_config = Some(config);
        self
    }

    #[cfg(feature = "tls")]
    /// Update the TLS handshake timeout on an already-configured [`crate::http::TlsConfig`] (`Duration::ZERO` disables).
    pub fn set_tls_handshake_timeout(&mut self, timeout: Duration) -> &mut Self {
        if let Some(ref mut tls) = self.tls_config {
            tls.set_handshake_timeout(timeout);
        }
        self
    }

    /// Boot the application's service providers.
    /// This loops through all registered providers and calls their `boot` methods.
    pub fn boot(&mut self) {
        if self.booted {
            return;
        }

        let kernel = self
            .make::<Kernel>()
            .expect("Kernel not found in container");
        let mut router_clone = (*kernel.get_router()).clone();

        for provider in &self.providers {
            provider.boot(&self.container, &mut router_clone);
        }

        let final_router = Arc::new(router_clone);
        kernel.set_router(Arc::clone(&final_router));
        self.container.instance_arc(final_router);

        self.booted = true;
    }

    /// Resolve an instance of type `T` from the application container.
    /// Equivalent to Laravel's `$app->make()`.
    pub fn make<T: Send + Sync + 'static>(&self) -> Result<Arc<T>, String> {
        self.container.make()
    }

    pub async fn handle_requests(self) -> Result<(), Box<dyn Error>> {
        let host = env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let port = env::var("PORT")
            .unwrap_or_else(|_| "7883".to_string())
            .parse::<u16>()?;
        self.listen(host, port).await
    }

    /// Start the TCP listener (analogous to `public/index.php` `$kernel->handle()`).
    async fn listen(self, host: String, port: u16) -> Result<(), Box<dyn Error>> {
        let addr = format!("{}:{}", host, port);
        let listener = bind_tcp_listener(&addr, LISTEN_BACKLOG).await?;
        #[cfg(feature = "tls")]
        let scheme = if self.tls_config.is_some() {
            "https"
        } else {
            "http"
        };
        #[cfg(not(feature = "tls"))]
        let scheme = "http";
        println!("🚀 Ruvel native server running on {}://{}", scheme, addr);

        self.serve(listener).await
    }

    /// Boot service providers and serve HTTP/1.x connections on an already-bound [`TcpListener`].
    pub async fn serve(mut self, listener: TcpListener) -> Result<(), Box<dyn Error>> {
        self.boot();

        let kernel: Arc<Kernel> = match self.make::<Kernel>() {
            Ok(k) => k,
            Err(e) => panic!("Failed to resolve Kernel from container: {}", e),
        };

        let server = Server::new(kernel, self.tcp_no_delay, self.keep_alive_timeout);
        #[cfg(feature = "tls")]
        let server = server.with_tls(self.tls_config);
        server.serve(listener).await
    }
}

async fn bind_tcp_listener(addr: &str, backlog: u32) -> io::Result<TcpListener> {
    let mut last_err = None;
    for sock_addr in lookup_host(addr).await? {
        let socket = match sock_addr {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        };
        let socket = match socket {
            Ok(s) => s,
            Err(err) => {
                last_err = Some(err);
                continue;
            }
        };
        #[cfg(not(windows))]
        let _ = socket.set_reuseaddr(true);
        if let Err(err) = socket.bind(sock_addr) {
            last_err = Some(err);
            continue;
        }
        match socket.listen(backlog) {
            Ok(listener) => return Ok(listener),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve to any address",
        )
    }))
}
