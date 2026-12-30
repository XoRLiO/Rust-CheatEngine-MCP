use crate::error::{ErrorCode, ToolError, ToolResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, watch};

pub const MAX_CONCURRENT_JOBS: usize = 16;
pub const MAX_STORED_JOBS: usize = 200;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    tx: Arc<watch::Sender<bool>>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(tx),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut rx = self.tx.subscribe();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn is_terminal(self) -> bool {
        !matches!(self, JobStatus::Running)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSummary {
    pub id: String,
    pub kind: String,
    pub pid: Option<u32>,
    pub status: JobStatus,
    pub progress: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub total_items: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ToolError>,
    pub created_ms: u64,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobResultPage {
    pub id: String,
    pub status: JobStatus,
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
    pub returned: usize,
    pub items: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<Value>,
}

struct JobEntry {
    summary: JobSummary,
    items: Vec<Value>,
    meta_summary: Option<Value>,
    token: CancellationToken,
    done_notify: Arc<Notify>,
}

pub struct JobContext {
    pub token: CancellationToken,
    pub id: String,
    manager: Arc<JobManager>,
}

impl JobContext {
    pub fn set_progress(&self, progress: f32, message: impl Into<String>) {
        self.manager
            .update_progress(&self.id, progress.clamp(0.0, 1.0), Some(message.into()));
    }
}

#[derive(Default)]
pub struct JobManager {
    jobs: Mutex<BTreeMap<String, JobEntry>>,
}

impl JobManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn update_progress(&self, id: &str, progress: f32, message: Option<String>) {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = jobs.get_mut(id)
            && entry.summary.status == JobStatus::Running
        {
            entry.summary.progress = progress;
            if message.is_some() {
                entry.summary.message = message;
            }
            entry.summary.updated_ms = now_ms();
        }
    }

    fn prune_if_needed(jobs: &mut BTreeMap<String, JobEntry>) {
        while jobs.len() >= MAX_STORED_JOBS {
            let oldest_finished = jobs
                .iter()
                .filter(|(_, e)| e.summary.status.is_terminal())
                .min_by_key(|(_, e)| e.summary.created_ms)
                .map(|(k, _)| k.clone());
            match oldest_finished {
                Some(k) => {
                    jobs.remove(&k);
                }
                None => break,
            }
        }
    }

    pub fn start_job<F, Fut>(
        self: &Arc<Self>,
        kind: impl Into<String>,
        pid: Option<u32>,
        work: F,
    ) -> ToolResult<JobSummary>
    where
        F: FnOnce(JobContext) -> Fut + Send + 'static,
        Fut: Future<Output = ToolResult<(Vec<Value>, Option<Value>)>> + Send + 'static,
    {
        let id = format!("job_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let ts = now_ms();
        let token = CancellationToken::new();
        let done_notify = Arc::new(Notify::new());
        let summary = JobSummary {
            id: id.clone(),
            kind: kind.into(),
            pid,
            status: JobStatus::Running,
            progress: 0.0,
            message: Some("started".to_string()),
            total_items: 0,
            error: None,
            created_ms: ts,
            updated_ms: ts,
        };

        {
            let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            let active_count = jobs
                .values()
                .filter(|e| e.summary.status == JobStatus::Running)
                .count();
            if active_count >= MAX_CONCURRENT_JOBS {
                return Err(ToolError::with_hint(
                    ErrorCode::ResourceExhausted,
                    format!("Maximum concurrent jobs reached ({MAX_CONCURRENT_JOBS})"),
                    "Wait for or cancel existing jobs via list_jobs / cancel_job",
                ));
            }
            Self::prune_if_needed(&mut jobs);
            jobs.insert(
                id.clone(),
                JobEntry {
                    summary: summary.clone(),
                    items: Vec::new(),
                    meta_summary: None,
                    token: token.clone(),
                    done_notify: done_notify.clone(),
                },
            );
        }

        let mgr = self.clone();
        let job_id = id.clone();
        let ctx = JobContext {
            token: token.clone(),
            id: id.clone(),
            manager: self.clone(),
        };

        tokio::spawn(async move {
            let outcome = work(ctx).await;
            let mut jobs = mgr.jobs.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = jobs.get_mut(&job_id) {
                entry.summary.updated_ms = now_ms();
                if entry.token.is_cancelled() || entry.summary.status == JobStatus::Cancelled {
                    entry.summary.status = JobStatus::Cancelled;
                    if entry.summary.message.is_none() {
                        entry.summary.message = Some("cancelled".to_string());
                    }
                } else {
                    match outcome {
                        Ok((items, meta)) => {
                            entry.summary.total_items = items.len();
                            entry.items = items;
                            entry.meta_summary = meta;
                            entry.summary.status = JobStatus::Completed;
                            entry.summary.progress = 1.0;
                            entry.summary.message = Some("completed".to_string());
                        }
                        Err(err) => {
                            entry.summary.status = JobStatus::Failed;
                            entry.summary.message = Some(err.message.clone());
                            entry.summary.error = Some(err);
                        }
                    }
                }
            }
            done_notify.notify_waiters();
        });

        Ok(summary)
    }

    pub fn get_job(&self, id: &str) -> ToolResult<JobSummary> {
        let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.get(id).map(|e| e.summary.clone()).ok_or_else(|| {
            ToolError::with_hint(
                ErrorCode::NotFound,
                format!("Job '{id}' not found"),
                "Call list_jobs to inspect active and recent jobs",
            )
        })
    }

    pub async fn wait_for_job(&self, id: &str, timeout: Duration) -> ToolResult<JobSummary> {
        let notify = {
            let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            let entry = jobs.get(id).ok_or_else(|| {
                ToolError::with_hint(
                    ErrorCode::NotFound,
                    format!("Job '{id}' not found"),
                    "Call list_jobs to inspect active and recent jobs",
                )
            })?;
            if entry.summary.status.is_terminal() {
                return Ok(entry.summary.clone());
            }
            entry.done_notify.clone()
        };

        let notified = notify.notified();
        // Re-check after registering waiter to avoid lost wakeups
        {
            let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = jobs.get(id)
                && entry.summary.status.is_terminal()
            {
                return Ok(entry.summary.clone());
            }
        }

        match tokio::time::timeout(timeout, notified).await {
            Ok(()) => self.get_job(id),
            Err(_) => Err(ToolError::with_hint(
                ErrorCode::Timeout,
                format!("Timed out waiting for job '{id}' after {} ms", timeout.as_millis()),
                "Poll get_job later or call cancel_job",
            )),
        }
    }

    pub fn get_job_result(&self, id: &str, offset: usize, limit: usize) -> ToolResult<JobResultPage> {
        let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let entry = jobs.get(id).ok_or_else(|| {
            ToolError::with_hint(
                ErrorCode::NotFound,
                format!("Job '{id}' not found"),
                "Call list_jobs to inspect active and recent jobs",
            )
        })?;
        let eff_limit = limit.clamp(1, 1000);
        let total = entry.items.len();
        let items: Vec<Value> = entry
            .items
            .iter()
            .skip(offset)
            .take(eff_limit)
            .cloned()
            .collect();
        let returned = items.len();
        Ok(JobResultPage {
            id: entry.summary.id.clone(),
            status: entry.summary.status,
            offset,
            limit: eff_limit,
            total,
            returned,
            items,
            summary: entry.meta_summary.clone(),
        })
    }

    pub fn cancel_job(&self, id: &str) -> ToolResult<JobSummary> {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let entry = jobs.get_mut(id).ok_or_else(|| {
            ToolError::with_hint(
                ErrorCode::NotFound,
                format!("Job '{id}' not found"),
                "Call list_jobs to inspect active and recent jobs",
            )
        })?;
        if !entry.summary.status.is_terminal() {
            entry.token.cancel();
            entry.summary.status = JobStatus::Cancelled;
            entry.summary.message = Some("cancelled".to_string());
            entry.summary.updated_ms = now_ms();
            entry.done_notify.notify_waiters();
        }
        Ok(entry.summary.clone())
    }

    pub fn list_jobs(&self, offset: usize, limit: usize) -> (Vec<JobSummary>, usize) {
        let jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let mut all: Vec<JobSummary> = jobs.values().map(|e| e.summary.clone()).collect();
        all.sort_by(|a, b| b.created_ms.cmp(&a.created_ms).then_with(|| a.id.cmp(&b.id)));
        let total = all.len();
        let eff_limit = limit.clamp(1, 500);
        let page = all.into_iter().skip(offset).take(eff_limit).collect();
        (page, total)
    }

    pub fn cancel_all_for_pid(&self, old_pid: u32) -> usize {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0;
        let ts = now_ms();
        for entry in jobs.values_mut() {
            if entry.summary.pid == Some(old_pid) && !entry.summary.status.is_terminal() {
                entry.token.cancel();
                entry.summary.status = JobStatus::Cancelled;
                entry.summary.message = Some(format!("cancelled due to PID change from {old_pid}"));
                entry.summary.updated_ms = ts;
                entry.done_notify.notify_waiters();
                count += 1;
            }
        }
        count
    }

    pub fn cancel_all(&self) -> usize {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0;
        let ts = now_ms();
        for entry in jobs.values_mut() {
            if !entry.summary.status.is_terminal() {
                entry.token.cancel();
                entry.summary.status = JobStatus::Cancelled;
                entry.summary.message = Some("cancelled on shutdown".to_string());
                entry.summary.updated_ms = ts;
                entry.done_notify.notify_waiters();
                count += 1;
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn test_job_lifecycle_progress_cancel_and_pagination() {
        let mgr = JobManager::new();

        // 1. Start a job producing 50 items and reporting progress
        let summary = mgr
            .start_job("test_scan", Some(100), |ctx| async move {
                ctx.set_progress(0.5, "halfway");
                let items: Vec<Value> = (0..50).map(|i| json!({ "idx": i })).collect();
                ctx.set_progress(1.0, "done");
                Ok((items, Some(json!({ "matches": 50 }))))
            })
            .expect("start_job");

        let done = mgr
            .wait_for_job(&summary.id, Duration::from_secs(2))
            .await
            .expect("wait_for_job");
        assert_eq!(done.status, JobStatus::Completed);
        assert_eq!(done.total_items, 50);

        let page = mgr
            .get_job_result(&summary.id, 10, 5)
            .expect("get_job_result");
        assert_eq!(page.total, 50);
        assert_eq!(page.returned, 5);
        assert_eq!(page.offset, 10);
        assert_eq!(page.limit, 5);
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.items[0]["idx"], 10);
        assert_eq!(page.items[4]["idx"], 14);

        // 2. Start a long-running job and cancel it via cancel_job
        let cancelled_flag = Arc::new(AtomicBool::new(false));
        let flag_clone = cancelled_flag.clone();
        let long_job = mgr
            .start_job("long_scan", Some(100), move |ctx| async move {
                ctx.token.cancelled().await;
                flag_clone.store(true, Ordering::Release);
                Ok((Vec::new(), None))
            })
            .expect("start long job");

        let cancelled = mgr.cancel_job(&long_job.id).expect("cancel_job");
        assert_eq!(cancelled.status, JobStatus::Cancelled);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(cancelled_flag.load(Ordering::Acquire));
    }
}
