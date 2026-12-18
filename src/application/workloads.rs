use super::Result;
use futures_util::future::BoxFuture;
use octopus::{
    config::AppConfig,
    dispatch::DispatchStore,
    domain::BrokerRecordMetadata,
    ingestion::IngestionStore,
    kafka::{CommitObserver, Poison},
    load::LoadStore,
    observability::Metrics,
    postgres::PgRuntime,
    processor::ProcessorId,
    projections::{ProjectionError, ProjectionStore, WirelessObservation},
    runtime::{
        consumer_workloads_observed, Backpressure, OutboxPublisher, Planner, RuntimeError,
        WirelessProjectionHandler,
    },
    supervision::{LeaseStore, Workload, WorkloadError},
};
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// Only advertise processors with concrete native runtime wiring.
const PERIODIC: [ProcessorId; 6] = [
    ProcessorId::SyncJobPlanner,
    ProcessorId::SyncBacklogRecovery,
    ProcessorId::SyncLoadDispatch,
    ProcessorId::SyncOutboxPublisher,
    ProcessorId::WirelessFrameNormalizer,
    ProcessorId::WirelessInventoryProjector,
];

pub fn validate(enabled: &BTreeSet<ProcessorId>) -> Result {
    if enabled.contains(&ProcessorId::SyncOutboxPublisher)
        && !enabled.contains(&ProcessorId::SyncBacklogRecovery)
    {
        return Err("sync-outbox-publisher requires sync-backlog-recovery".into());
    }
    let available: Vec<_> = ProcessorId::KAFKA_CONSUMERS
        .into_iter()
        .chain(PERIODIC)
        .collect();
    octopus::processor::select_workloads(enabled, &available)?;
    Ok(())
}

struct Wireless(ProjectionStore);

impl WirelessProjectionHandler for Wireless {
    fn decode(&self, raw: &str) -> std::result::Result<WirelessObservation, Poison> {
        let value: Value =
            serde_json::from_str(raw).map_err(|_| Poison::invalid("invalid wireless JSON"))?;
        WirelessObservation::from_value(&value).map_err(|e| Poison::invalid(e.to_string()))
    }

    fn project(
        &self,
        observation: WirelessObservation,
        metadata: BrokerRecordMetadata,
    ) -> BoxFuture<'_, std::result::Result<(), RuntimeError>> {
        Box::pin(async move {
            self.0
                .project_wireless_observation(observation, &metadata)
                .await
                .map(|_| ())
                .map_err(|e| match e {
                    ProjectionError::Invalid(message) => RuntimeError::Permanent(message.into()),
                    ProjectionError::CoordinateConflict => RuntimeError::Invariant(e.to_string()),
                    // Database or schema failures must keep the broker offset uncommitted.
                    ProjectionError::Database(_) => RuntimeError::Retryable(e.to_string()),
                })
        })
    }
}

struct Commits(Metrics);

impl CommitObserver for Commits {
    fn committed(&self, _: &str, _: &str, _: i32, _: i64, records: u64) {
        self.0.broker_committed(records);
    }
}

pub fn build(
    config: &AppConfig,
    enabled: &BTreeSet<ProcessorId>,
    db: Arc<PgRuntime>,
    backpressure: Backpressure,
    metrics: &Metrics,
) -> Result<Vec<Workload>> {
    let mut workloads = Vec::new();
    if ProcessorId::KAFKA_CONSUMERS
        .iter()
        .any(|id| enabled.contains(id))
    {
        let load = LoadStore::new(
            db.clone(),
            config.sync.outbox_dir.clone().into(),
            500,
            config.postgres.load_chunk_max_bytes as usize,
        );
        let wireless =
            ProjectionStore::with_wireless(db.clone(), config.wireless.projection.clone());
        workloads.extend(
            consumer_workloads_observed(
                config,
                IngestionStore::new(db.clone()),
                Arc::new(load),
                Arc::new(Wireless(wireless)),
                backpressure,
                Some(Arc::new(Commits(metrics.clone()))),
            )?
            .into_iter()
            .filter(|w| enabled.contains(&w.id)),
        );
    }
    let interval = Duration::from_millis(config.cron.idle_sleep_ms as u64);
    let owner = Uuid::new_v4().to_string();
    let dispatch = DispatchStore::new(db.clone());
    let projections =
        ProjectionStore::with_wireless(db.clone(), config.wireless.projection.clone());
    for id in PERIODIC.into_iter().filter(|id| enabled.contains(id)) {
        if id == ProcessorId::SyncOutboxPublisher {
            let publisher = OutboxPublisher::new(
                dispatch.clone(),
                &config.kafka,
                owner.clone(),
                config.cron.batch_dispatch_lease_seconds,
                config.cron.scan_retry_backoff_seconds,
                config.cron.batch_dispatch_retry_max_seconds,
            )?;
            workloads.push(publisher.workload(interval, config.cron.dispatch_batch_size as usize));
            continue;
        }
        let planner = Planner::new(db.clone(), config);
        let leases = LeaseStore::new(db.clone());
        let dispatch = dispatch.clone();
        let projections = projections.clone();
        let interval = if id == ProcessorId::WirelessInventoryProjector {
            Duration::from_secs(10)
        } else {
            interval
        };
        let limit = config.cron.ingest_batch_size;
        let attempts = config.cron.batch_max_attempts;
        let owner = owner.clone();
        let ttl = (interval * 2).as_secs().max(30) as i32;
        workloads.push(Workload::new(id, move |stop| {
            let (planner, leases, dispatch, owner) = (
                planner.clone(),
                leases.clone(),
                dispatch.clone(),
                owner.clone(),
            );
            let projections = projections.clone();
            Box::pin(async move {
                while wait_for_fenced_tick(interval, &stop).await {
                    let planner = planner.clone();
                    let dispatch = dispatch.clone();
                    let projections = projections.clone();
                    let result = leases
                        .run_fenced(id, &owner, ttl, stop.clone(), move |_| {
                            Box::pin(async move {
                                match id {
                                    ProcessorId::SyncJobPlanner => planner_tick(&planner).await,
                                    ProcessorId::SyncBacklogRecovery => {
                                        recovery_tick(&planner).await
                                    }
                                    ProcessorId::SyncLoadDispatch => {
                                        dispatch_tick(&dispatch, i64::from(limit), attempts).await
                                    }
                                    ProcessorId::WirelessFrameNormalizer => projections
                                        .normalize_wireless_frames(limit)
                                        .await
                                        .map(|_| ())
                                        .map_err(projection_workload_error),
                                    ProcessorId::WirelessInventoryProjector => projections
                                        .project_wireless_inventory(limit)
                                        .await
                                        .map(|_| ())
                                        .map_err(projection_workload_error),
                                    _ => unreachable!("fenced periodic processor"),
                                }
                            })
                        })
                        .await;
                    if stop.is_cancelled() {
                        return Ok(());
                    }
                    result?;
                }
                Ok(())
            })
        }));
    }
    Ok(workloads)
}

fn projection_workload_error(error: ProjectionError) -> WorkloadError {
    match error {
        ProjectionError::Database(error) => error.into(),
        error => WorkloadError::Terminal(error.to_string()),
    }
}

async fn planner_tick(planner: &Planner) -> std::result::Result<(), WorkloadError> {
    planner.process_ingest().await?;
    Ok(())
}

async fn recovery_tick(planner: &Planner) -> std::result::Result<(), WorkloadError> {
    planner
        .recover_stale_batches()
        .await
        .map_err(octopus::runtime::load_workload)?;
    Ok(())
}

async fn dispatch_tick(
    dispatch: &DispatchStore,
    limit: i64,
    attempts: i32,
) -> std::result::Result<(), WorkloadError> {
    dispatch
        .enqueue_pending(limit, attempts)
        .await
        .map_err(octopus::runtime::load_workload)?;
    Ok(())
}

async fn wait_for_fenced_tick(interval: Duration, stop: &CancellationToken) -> bool {
    tokio::select! {
        biased;
        _ = stop.cancelled() => false,
        _ = tokio::time::sleep(interval) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fenced_tick_waits_before_starting_and_observes_cancellation() {
        let stop = CancellationToken::new();
        let tick = wait_for_fenced_tick(Duration::from_secs(60), &stop);
        tokio::pin!(tick);
        assert!(futures_util::poll!(&mut tick).is_pending());
        stop.cancel();
        assert!(!tick.await);
    }

    #[test]
    fn outbox_publisher_requires_backlog_recovery() {
        assert!(validate(&BTreeSet::new()).is_ok());
        let mut enabled = BTreeSet::from([
            ProcessorId::SyncJobPlanner,
            ProcessorId::SyncLoadDispatch,
            ProcessorId::SyncOutboxPublisher,
        ]);
        assert_eq!(
            validate(&enabled).unwrap_err().to_string(),
            "sync-outbox-publisher requires sync-backlog-recovery"
        );
        enabled.insert(ProcessorId::SyncBacklogRecovery);
        assert!(validate(&enabled).is_ok());
    }

    #[test]
    fn wireless_device_inventory_pipeline_has_native_workloads() {
        let enabled = BTreeSet::from([
            ProcessorId::SyncLoadConsumer,
            ProcessorId::WirelessFrameNormalizer,
            ProcessorId::WirelessInventoryProjector,
        ]);
        assert!(validate(&enabled).is_ok());
    }
}
