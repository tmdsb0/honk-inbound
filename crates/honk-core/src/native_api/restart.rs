//! Operator-requested process restart.
//!
//! The endpoint only acknowledges and then asks the control plane for the
//! same graceful shutdown SIGTERM triggers; bringing the process back is the
//! service manager's job (`Restart=always` under systemd).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::sync::mpsc;

use super::types::RequestId;
use super::{ApiError, ErrorCode, NativeState, body, parse_query};
use crate::control::ControlCommand;

/// Lets the acknowledgement reach the client before shutdown closes listeners.
const ACK_DELAY: Duration = Duration::from_millis(300);
/// A wedged control channel must not turn restart into a hang.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct RestartTrigger {
    requested: AtomicBool,
    commands: mpsc::Sender<ControlCommand>,
}

impl RestartTrigger {
    pub(super) fn new(commands: mpsc::Sender<ControlCommand>) -> Arc<Self> {
        Arc::new(Self {
            requested: AtomicBool::new(false),
            commands,
        })
    }

    /// Returns true only for the first request; later ones are no-ops because
    /// shutdown is already on its way.
    fn request(self: &Arc<Self>) -> bool {
        if self.requested.swap(true, Ordering::AcqRel) {
            return false;
        }
        let trigger = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(ACK_DELAY).await;
            tracing::info!("restart requested through native API, shutting down...");
            match tokio::time::timeout(
                SEND_TIMEOUT,
                trigger.commands.send(ControlCommand::Shutdown),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    tracing::warn!("restart: control plane already gone, exiting directly");
                    std::process::exit(0);
                }
                Err(_) => {
                    tracing::warn!("restart: shutdown command not accepted in time, exiting");
                    std::process::exit(0);
                }
            }
        });
        true
    }
}

pub(super) async fn restart(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    let bytes = body::buffered(request.into_body()).await;
    body::no_inputs(&bytes, || {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::InvalidRequest,
            "Restart takes no inputs",
            None,
        )
    })?;
    let first = state.restart.request();
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "restarting": true, "alreadyRequested": !first })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_request_sends_one_shutdown_and_repeats_are_noops() {
        let (tx, mut rx) = mpsc::channel(4);
        let trigger = RestartTrigger::new(tx);
        assert!(trigger.request());
        assert!(!trigger.request());
        let command = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("shutdown arrives")
            .expect("channel open");
        assert!(matches!(command, ControlCommand::Shutdown));
        assert!(rx.try_recv().is_err(), "exactly one shutdown command");
    }
}
