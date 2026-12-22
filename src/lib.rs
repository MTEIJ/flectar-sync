//! A self-hosted server for the Flectar Mail Sync protocol, version 1.
//!
//! It stores what devices seal and never holds a key: SPEC §6 is the API,
//! §9 what the server may and may not learn.

pub mod api;
pub mod body;
pub mod config;
pub mod db;
pub mod error;
pub mod files;
pub mod hub;
pub mod limit;
pub mod net;
pub mod page;
pub mod pairing;
pub mod store;
pub mod sweep;
pub mod util;

use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Serve on `listener` until `shutdown`, then finish what is under way.
pub async fn run(
    config: config::Config,
    listener: TcpListener,
    shutdown: CancellationToken,
) -> Result<(), String> {
    let open_files = net::open_files_limit();
    // Leave room for the database, stored files and the rest.
    let max_connections = open_files.saturating_sub(256).max(64);
    let max_streams = (open_files / 2).clamp(32, 32 * 1024);
    let files = match &config.files_dir {
        Some(dir) => Some(files::Files::open(dir, &config.public_url)?),
        None => None,
    };
    let db = db::Db::open(&config.database)?;
    let app = api::App::new(config, db, files, max_streams, shutdown.clone())?;
    let app = Arc::new(app);
    let sweeper = tokio::spawn(sweep::run(Arc::clone(&app)));
    let page = page::Page::new(&app.config.public_url)?;
    let router = api::router(Arc::clone(&app), page);
    net::serve(listener, router, max_connections, shutdown).await;
    let _ = sweeper.await;
    app.db.close().await;
    Ok(())
}
