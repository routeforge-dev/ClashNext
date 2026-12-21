//! A plan and its counters belong to one Mixed listener. Pausing retains the
//! reviewed bytes; revocation drops them without affecting in-flight requests.
use cn_ir::rewrite::CompiledRewritePlan;
use serde_json::{json, Value};
use std::{ops::Deref, sync::{atomic::{AtomicU64, Ordering}, Arc}};

#[derive(Default)]
pub(crate) struct RewriteHits {
    pub(crate) map_local: AtomicU64,
    pub(crate) url: AtomicU64,
    pub(crate) request_headers: AtomicU64,
    pub(crate) response_headers: AtomicU64,
    pub(crate) response_body: AtomicU64,
}

pub(crate) struct SessionPlan {
    pub(crate) plan: Arc<CompiledRewritePlan>,
    pub(crate) hits: RewriteHits,
}

impl Deref for SessionPlan {
    type Target = CompiledRewritePlan;
    fn deref(&self) -> &Self::Target { &self.plan }
}

#[derive(Default)]
pub(crate) struct RewriteSession {
    generation: u64,
    enabled: bool,
    profile_scoped: bool,
    loaded: Option<Arc<SessionPlan>>,
}

impl RewriteSession {
    pub(crate) fn active(&self) -> Option<Arc<SessionPlan>> {
        if self.enabled { self.loaded.clone() } else { None }
    }

    pub(crate) fn enabled(&self) -> bool { self.enabled }

    pub(crate) fn revoke(&mut self) {
        self.generation += 1;
        self.enabled = false;
        self.profile_scoped = false;
        self.loaded = None;
    }

    pub(crate) fn profile_changed(&mut self) {
        if self.profile_scoped || self.loaded.is_none() { self.revoke(); }
    }

    pub(crate) fn scope_to_profile(&mut self) {
        self.profile_scoped = true;
    }

    #[cfg(feature = "module-library")]
    pub(crate) fn generation(&self) -> u64 { self.generation }

    #[cfg(feature = "module-library")]
    pub(crate) fn local_report(&self) -> Value {
        let mut result = self.report().unwrap_or_else(|| json!({
            "enabled":false, "generation":self.generation,
            "counts":{"map_local":0,"url":0,"header":0,"body":0},
            "hits":{"map_local":0,"url":0,"request_headers":0,"response_headers":0,"response_body":0},
        }));
        result["status"] = json!("ok");
        result
    }

    pub(crate) fn install(&mut self, plan: Option<Arc<CompiledRewritePlan>>) {
        let plan = plan.filter(|p| !p.is_empty());
        if plan.is_none() && self.loaded.is_none() { return; }
        self.generation += 1;
        self.enabled = plan.is_some();
        self.profile_scoped = false;
        self.loaded = plan.map(|plan| Arc::new(SessionPlan { plan, hits: RewriteHits::default() }));
    }

    pub(crate) fn set_enabled(&mut self, generation: u64, enabled: bool) -> Option<Value> {
        if self.generation != generation || self.loaded.is_none() { return None; }
        if self.enabled != enabled {
            self.generation += 1;
            self.enabled = enabled;
        }
        self.report()
    }

    pub(crate) fn report(&self) -> Option<Value> {
        let loaded = self.loaded.as_ref()?;
        let hits = &loaded.hits;
        Some(json!({
            "enabled": self.enabled, "generation": self.generation,
            "counts": loaded.rule_counts(),
            "hits": {
                "map_local": hits.map_local.load(Ordering::Relaxed),
                "url": hits.url.load(Ordering::Relaxed),
                "request_headers": hits.request_headers.load(Ordering::Relaxed),
                "response_headers": hits.response_headers.load(Ordering::Relaxed),
                "response_body": hits.response_body.load(Ordering::Relaxed),
            }
        }))
    }
}
