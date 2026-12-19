use super::{Capability, Client, GameApError, HttpTransport, Lifecycle, TransportError};
use serde::Deserialize;
use std::{num::NonZeroU64, time::Duration};
use tokio::time::{sleep, timeout};

// Leave time for the controller's final observation under its 60-second operation lease.
const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(45);
const POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Deserialize)]
struct Server {
    id: NonZeroU64,
    ds_id: NonZeroU64,
}

#[derive(Deserialize)]
struct SubmittedTask {
    #[serde(rename = "gdaemonTaskId")]
    id: NonZeroU64,
}

#[derive(Deserialize)]
struct DaemonTask {
    id: NonZeroU64,
    server_id: NonZeroU64,
    dedicated_server_id: NonZeroU64,
    task: String,
    status: TaskStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum TaskStatus {
    Waiting,
    Working,
    Success,
    Error,
    Canceled,
}

impl<T: HttpTransport> Client<T> {
    /// Submit once. A running server alone cannot prove that a restart completed.
    pub async fn lifecycle(
        &self,
        server: &str,
        node: &str,
        action: Lifecycle,
    ) -> Result<(), GameApError> {
        if !self.capabilities.allows_mutation(Capability::Lifecycle) {
            return Err(GameApError::Unsupported(Capability::Lifecycle));
        }
        let server: NonZeroU64 = server.parse().map_err(|_| GameApError::InvalidPath)?;
        let node: NonZeroU64 = node.parse().map_err(|_| GameApError::InvalidPath)?;
        timeout(LIFECYCLE_TIMEOUT, self.run_lifecycle(server, node, action))
            .await
            .map_err(|_| GameApError::Transport(TransportError::Timeout))?
    }

    async fn run_lifecycle(
        &self,
        server: NonZeroU64,
        node: NonZeroU64,
        action: Lifecycle,
    ) -> Result<(), GameApError> {
        let target: Server = self
            .empty_json_request("GET", format!("/api/servers/{server}"))
            .await?;
        if target.id != server || target.ds_id != node {
            return Err(GameApError::Decode("GameAP server binding mismatch".into()));
        }
        let (command, task_name) = match action {
            Lifecycle::Start => ("start", "gsstart"),
            Lifecycle::Stop => ("stop", "gsstop"),
            Lifecycle::Restart => ("restart", "gsrest"),
        };
        let submitted: SubmittedTask = self
            .empty_json_request("POST", format!("/api/servers/{server}/{command}"))
            .await?;
        loop {
            let task: DaemonTask = self
                .empty_json_request("GET", format!("/api/gdaemon_tasks/{}", submitted.id))
                .await?;
            if task.id != submitted.id
                || task.server_id != server
                || task.dedicated_server_id != node
                || task.task != task_name
            {
                return Err(GameApError::Decode("GameAP daemon task mismatch".into()));
            }
            match task.status {
                TaskStatus::Success => break,
                TaskStatus::Error => return Err(GameApError::TaskFailed),
                TaskStatus::Canceled => return Err(GameApError::Cancelled),
                TaskStatus::Waiting | TaskStatus::Working => sleep(POLL_INTERVAL).await,
            }
        }
        // Daemons report processActive separately, sometimes several seconds after success.
        let server = server.to_string();
        while self.status(&server).await?.process_active != (action != Lifecycle::Stop) {
            sleep(POLL_INTERVAL).await;
        }
        Ok(())
    }
}
