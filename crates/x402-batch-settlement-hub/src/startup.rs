//! Startup checks and the server entry point.

use std::sync::Arc;

use crate::chain::ChainClient;
use crate::chain::alloy::AlloyChain;
use crate::clock::SystemClock;
use crate::config::HubConfig;
use crate::contracts::{
    BATCH_SETTLEMENT_ADDRESS, ERC3009_COLLECTOR_ADDRESS, batch_settlement_artifact, batch_settlement_immutables,
    erc3009_collector_artifact, erc3009_collector_immutables,
};
use crate::error::HubError;
use crate::http::{AppState, admin_router, public_router};
use crate::hub::Hub;
use crate::store::pg::PgStore;
use crate::watch::spawn_workers;

/// Refuses to run unless the code at `0x4020…0003` and `0x4020…0004` is the
/// committed runtime code with the immutables this chain must hold (the
/// settlement's EIP-712 domain for `chain_id`, the collector's settlement
/// address) (R2 contract §3.6).
///
/// # Errors
///
/// [`HubError::Config`] naming the mismatching contract; RPC failure.
pub async fn check_contract_code(chain: &dyn ChainClient, chain_id: u64) -> Result<(), HubError> {
    for (name, address, artifact, immutables) in [
        (
            "x402BatchSettlement",
            BATCH_SETTLEMENT_ADDRESS,
            batch_settlement_artifact(),
            batch_settlement_immutables(chain_id),
        ),
        (
            "ERC3009DepositCollector",
            ERC3009_COLLECTOR_ADDRESS,
            erc3009_collector_artifact(),
            erc3009_collector_immutables(),
        ),
    ] {
        let code = chain.code(address).await?;
        if !artifact.matches_runtime(&code, &immutables) {
            return Err(HubError::Config(format!(
                "code at {address} is not the committed {name} runtime for chain {chain_id} ({} bytes onchain)",
                code.len()
            )));
        }
    }
    Ok(())
}

/// Runs the hub until SIGINT/SIGTERM.
///
/// # Errors
///
/// Configuration, database, chain-id or contract-code failure at startup, or a
/// listener failure.
pub async fn run(config: HubConfig) -> Result<(), HubError> {
    // Postgres may still be starting next to the hub (compose, Kubernetes): retry
    // the first connection for about a minute before giving up.
    let mut attempt = 0u32;
    let store = loop {
        match PgStore::connect(&config.database_url).await {
            Ok(store) => break store,
            Err(err) if attempt < 30 => {
                attempt += 1;
                tracing::warn!(%err, attempt, "database not reachable yet; retrying");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Err(err) => return Err(err.into()),
        }
    };
    let sender = config.tx_sender.address();
    let Some(_lock) = PgStore::try_sender_lock(&config.database_url, &sender).await? else {
        return Err(HubError::Config(format!("another hub process holds the sender lock for {sender}")));
    };
    let chain = AlloyChain::new(&config.rpc_url)?;
    let chain_id = chain.chain_id().await?;
    if chain_id != config.params.chain_id {
        return Err(HubError::Config(format!("HUB_CHAIN_ID {} but eth_chainId {chain_id}", config.params.chain_id)));
    }
    check_contract_code(&chain, chain_id).await?;

    let hub = Arc::new(Hub::new(
        config.params.clone(),
        Arc::new(store),
        Arc::new(chain),
        Arc::new(SystemClock),
        config.tx_sender.clone(),
        config.receiver_authorizer.clone(),
    ));
    let report = hub.recover().await?;
    tracing::info!(?report, sender = %sender, authorizer = %hub.authorizer_address(), "hub recovered");

    let claim_enabled = config.claim_interval.is_some() || config.params.claim_threshold > 0;
    spawn_workers(&hub, config.claim_interval, config.watch_interval, claim_enabled);

    let state = AppState::new(Arc::clone(&hub), config.admin_token.clone(), config.facilitator_token.clone());
    let public = tokio::net::TcpListener::bind(config.listen_addr)
        .await
        .map_err(|err| HubError::Config(format!("bind {}: {err}", config.listen_addr)))?;
    let admin = tokio::net::TcpListener::bind(config.admin_addr)
        .await
        .map_err(|err| HubError::Config(format!("bind {}: {err}", config.admin_addr)))?;
    tracing::info!(listen = %config.listen_addr, admin = %config.admin_addr, "serving");
    let public = axum::serve(public, public_router(Arc::clone(&state))).with_graceful_shutdown(shutdown());
    let admin = axum::serve(admin, admin_router(state)).with_graceful_shutdown(shutdown());
    let (a, b) = tokio::join!(public, admin);
    a.and(b).map_err(|err| HubError::Internal(format!("server: {err}")))
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut signal) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    tracing::info!("shutting down");
}
