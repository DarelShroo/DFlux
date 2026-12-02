use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, watch};

const MAX_ROUTE_CACHE_ENTRIES: usize = 5_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Decision {
    Direct,
    Remote,
    #[allow(dead_code)]
    Unknown,
}

#[derive(Clone, Debug)]
pub struct RouteState {
    pub decision: Decision,
    pub expires_at: Instant,
    pub failures: u32,
    generation: u128,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct RouteKey {
    hostname: String,
    port: u16,
}

impl RouteKey {
    fn new(hostname: &str, port: u16) -> Self {
        Self {
            hostname: hostname.trim_end_matches('.').to_ascii_lowercase(),
            port,
        }
    }
}

#[derive(Default)]
struct RouteCache {
    entries: HashMap<RouteKey, RouteState>,
    insertion_order: VecDeque<(RouteKey, u128)>,
    next_generation: u128,
}

impl RouteCache {
    fn insert(&mut self, key: RouteKey, mut state: RouteState) {
        if !self.entries.contains_key(&key) {
            while self.entries.len() >= MAX_ROUTE_CACHE_ENTRIES {
                self.evict_oldest();
            }
        }

        self.next_generation = self.next_generation.wrapping_add(1);
        state.generation = self.next_generation;
        self.insertion_order
            .push_back((key.clone(), state.generation));
        self.entries.insert(key, state);

        if self.insertion_order.len() > MAX_ROUTE_CACHE_ENTRIES * 2 {
            self.compact_order();
        }
    }

    fn evict_oldest(&mut self) {
        while let Some((key, generation)) = self.insertion_order.pop_front() {
            if self
                .entries
                .get(&key)
                .is_some_and(|entry| entry.generation == generation)
            {
                self.entries.remove(&key);
                return;
            }
        }

        // The queue is maintained alongside every insertion. Keep this recovery path
        // bounded by the cache size if it ever becomes inconsistent.
        if let Some(key) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.generation)
            .map(|(key, _)| key.clone())
        {
            self.entries.remove(&key);
        }
    }

    fn compact_order(&mut self) {
        let mut current = self
            .entries
            .iter()
            .map(|(key, entry)| (entry.generation, key.clone()))
            .collect::<Vec<_>>();
        current.sort_unstable_by_key(|(generation, _)| *generation);
        self.insertion_order = current
            .into_iter()
            .map(|(generation, key)| (key, generation))
            .collect();
    }
}

type Inflight = HashMap<RouteKey, watch::Receiver<Option<Decision>>>;

enum FlightAction {
    Wait(watch::Receiver<Option<Decision>>),
    Lead(watch::Sender<Option<Decision>>),
}

#[derive(Clone)]
pub struct StateManager {
    cache: Arc<RwLock<RouteCache>>,
    inflight: Arc<Mutex<Inflight>>,
    base_ttl: Duration,
}

impl StateManager {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            cache: Arc::new(RwLock::new(RouteCache::default())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            base_ttl: Duration::from_secs(ttl_secs),
        }
    }

    pub async fn get_decision(&self, hostname: &str, port: u16) -> Option<Decision> {
        let cache = self.cache.read().await;
        let key = RouteKey::new(hostname, port);
        cache
            .entries
            .get(&key)
            .filter(|state| Instant::now() < state.expires_at)
            .map(|state| state.decision)
    }

    pub async fn set_decision(&self, hostname: &str, port: u16, decision: Decision, failed: bool) {
        self.set_decision_for_key(RouteKey::new(hostname, port), decision, failed)
            .await;
    }

    async fn set_decision_for_key(&self, key: RouteKey, decision: Decision, failed: bool) {
        let mut cache = self.cache.write().await;

        let failures = if failed {
            cache
                .entries
                .get(&key)
                .map_or(1, |existing| existing.failures.saturating_add(1))
        } else {
            0
        };

        // Exponential backoff for failures: 30s, 60s, 120s, max 240s.
        let ttl = if failed {
            let backoff = 15 * (2_u64.pow(failures.min(4)));
            Duration::from_secs(backoff)
        } else if decision == Decision::Remote {
            Duration::from_secs(self.base_ttl.as_secs().min(120))
        } else {
            Duration::from_secs(self.base_ttl.as_secs().min(300))
        };

        cache.insert(
            key,
            RouteState {
                decision,
                expires_at: Instant::now() + ttl,
                failures,
                generation: 0,
            },
        );
    }

    /// Shares a route probe for a hostname and destination port.
    /// A cancelled leader releases its slot; waiters retry with their own evaluator.
    pub async fn get_or_evaluate<F, Fut>(&self, hostname: &str, port: u16, eval_fn: F) -> Decision
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = (Decision, bool)>,
    {
        let key = RouteKey::new(hostname, port);
        let mut eval_fn = Some(eval_fn);

        loop {
            // Hold the read lock while registering a flight so a decision cannot be
            // inserted and its flight removed between the cache check and registration.
            let cache = self.cache.read().await;
            if let Some(state) = cache
                .entries
                .get(&key)
                .filter(|state| Instant::now() < state.expires_at)
            {
                return state.decision;
            }

            let action = {
                let mut inflight = lock_unpoisoned(&self.inflight);
                if let Some(existing) = inflight.get(&key) {
                    FlightAction::Wait(existing.clone())
                } else {
                    let (sender, receiver) = watch::channel(None);
                    inflight.insert(key.clone(), receiver);
                    FlightAction::Lead(sender)
                }
            };
            drop(cache);

            match action {
                FlightAction::Wait(mut receiver) => loop {
                    if let Some(decision) = *receiver.borrow() {
                        return decision;
                    }
                    if receiver.changed().await.is_err() {
                        break;
                    }
                },
                FlightAction::Lead(sender) => {
                    let leader = FlightLeader::new(self.inflight.clone(), key.clone(), sender);
                    let eval = eval_fn
                        .take()
                        .expect("an evaluator is consumed only by the leader");
                    let (decision, failed) = eval().await;
                    self.set_decision_for_key(key, decision, failed).await;
                    leader.finish(decision);
                    return decision;
                }
            }
        }
    }

    /// Reports that a connection failed on a route.
    /// If consecutive failures reach threshold, invalidates the cached decision.
    pub async fn record_failure(&self, hostname: &str, port: u16) {
        let mut cache = self.cache.write().await;
        let key = RouteKey::new(hostname, port);
        if let Some(state) = cache.entries.get_mut(&key) {
            state.failures = state.failures.saturating_add(1);
            if state.failures >= 3 {
                state.expires_at = Instant::now();
            }
        }
    }

    /// Records the route which actually established the client connection.
    pub async fn record_route_success(&self, hostname: &str, port: u16, decision: Decision) {
        self.set_decision(hostname, port, decision, false).await;
    }

    /// Reports successful data transfer on a route to reset failure counters.
    pub async fn record_success(&self, hostname: &str, port: u16) {
        let mut cache = self.cache.write().await;
        if let Some(state) = cache.entries.get_mut(&RouteKey::new(hostname, port))
            && state.failures > 0
        {
            state.failures = 0;
        }
    }

    #[cfg(test)]
    pub async fn cache_len(&self) -> usize {
        self.cache.read().await.entries.len()
    }
}

struct FlightLeader {
    inflight: Arc<Mutex<Inflight>>,
    key: RouteKey,
    sender: Option<watch::Sender<Option<Decision>>>,
}

impl FlightLeader {
    fn new(
        inflight: Arc<Mutex<Inflight>>,
        key: RouteKey,
        sender: watch::Sender<Option<Decision>>,
    ) -> Self {
        Self {
            inflight,
            key,
            sender: Some(sender),
        }
    }

    fn finish(mut self, decision: Decision) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(Some(decision));
        }
        lock_unpoisoned(&self.inflight).remove(&self.key);
    }
}

impl Drop for FlightLeader {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            sender.send_replace(None);
        }
        lock_unpoisoned(&self.inflight).remove(&self.key);
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[tokio::test]
    async fn decision_cache_is_scoped_by_hostname_and_port() {
        let manager = StateManager::new(30);
        manager
            .set_decision("same.example", 80, Decision::Remote, false)
            .await;

        let evaluated = Arc::new(AtomicUsize::new(0));
        let count = evaluated.clone();
        let port_443 = manager
            .get_or_evaluate("same.example", 443, move || async move {
                count.fetch_add(1, Ordering::SeqCst);
                (Decision::Direct, false)
            })
            .await;

        assert_eq!(port_443, Decision::Direct);
        assert_eq!(evaluated.load(Ordering::SeqCst), 1);
        assert_eq!(
            manager.get_decision("same.example", 80).await,
            Some(Decision::Remote)
        );
        assert_eq!(
            manager.get_decision("same.example", 443).await,
            Some(Decision::Direct)
        );
    }

    #[tokio::test]
    async fn cancelled_singleflight_leader_is_removed_and_waiter_retries() {
        let manager = StateManager::new(30);
        let started = Arc::new(Notify::new());
        let leader_started = started.clone();
        let leader_manager = manager.clone();
        let leader = tokio::spawn(async move {
            leader_manager
                .get_or_evaluate("cancelled.example", 443, move || async move {
                    leader_started.notify_one();
                    std::future::pending::<(Decision, bool)>().await
                })
                .await
        });

        started.notified().await;
        let evaluations = Arc::new(AtomicUsize::new(0));
        let waiter_evaluations = evaluations.clone();
        let waiter_manager = manager.clone();
        let waiter = tokio::spawn(async move {
            waiter_manager
                .get_or_evaluate("cancelled.example", 443, move || async move {
                    waiter_evaluations.fetch_add(1, Ordering::SeqCst);
                    (Decision::Remote, false)
                })
                .await
        });
        tokio::task::yield_now().await;

        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("waiter should retry after leader cancellation")
                .unwrap(),
            Decision::Remote
        );
        assert_eq!(evaluations.load(Ordering::SeqCst), 1);
        assert_eq!(
            manager.get_decision("cancelled.example", 443).await,
            Some(Decision::Remote)
        );
    }

    #[tokio::test]
    async fn panicking_singleflight_leader_does_not_leave_a_stale_receiver() {
        let manager = StateManager::new(30);
        let leader_manager = manager.clone();
        let leader = tokio::spawn(async move {
            leader_manager
                .get_or_evaluate("panic.example", 443, || async {
                    panic!("simulated evaluator panic");
                    #[allow(unreachable_code)]
                    (Decision::Direct, false)
                })
                .await
        });
        assert!(leader.await.unwrap_err().is_panic());

        let decision = tokio::time::timeout(
            Duration::from_secs(1),
            manager.get_or_evaluate("panic.example", 443, || async { (Decision::Remote, false) }),
        )
        .await
        .expect("a panic must not leave the flight entry behind");
        assert_eq!(decision, Decision::Remote);
    }

    #[tokio::test]
    async fn route_cache_never_exceeds_its_cardinality_limit() {
        let manager = StateManager::new(300);
        for index in 0..(MAX_ROUTE_CACHE_ENTRIES + 1) {
            manager
                .set_decision(
                    &format!("host-{index}.example"),
                    443,
                    Decision::Direct,
                    false,
                )
                .await;
        }

        assert_eq!(manager.cache_len().await, MAX_ROUTE_CACHE_ENTRIES);
        assert_eq!(manager.get_decision("host-0.example", 443).await, None);
        assert_eq!(
            manager
                .get_decision(&format!("host-{MAX_ROUTE_CACHE_ENTRIES}.example"), 443)
                .await,
            Some(Decision::Direct)
        );
    }
}
