//! The apply pipeline, shared by `Apply` and the flake watcher: evaluate a
//! flake reference, validate and admit the configuration, pin images, build
//! the service closures, and record the revision for the controller.

use std::sync::Arc;

use tokio::sync::RwLock;

use super::audit::{AuditAction, AuditLog, AuditOutcome};
use super::events::{EventCategory, EventLevel, EventStore};
use crate::proto::ApplyStatus::{self, ApplyInProgress};
use crate::raft::state::{Command, FlakeWatch, FleetStateMachine};
use crate::secrets::store::SecretStore;

/// What a revision does to the flake watch.
#[derive(Debug, Clone)]
pub enum WatchChange {
    /// Stop any watch (a plain apply).
    Stop,
    /// Start (or replace) a watch (`apply --watch-flake`).
    Start(FlakeWatch),
    /// Keep this watch, which must still be the current one when the
    /// revision is recorded: the watcher never overrides an operator who
    /// stopped or replaced it while the revision was building.
    Keep(FlakeWatch),
}

#[derive(Clone)]
pub struct ApplyPipeline {
    pub(super) raft_state: FleetStateMachine,
    pub(super) controller: super::controller::Controller,
    pub(super) gcroots: std::path::PathBuf,
    pub(super) secret_store: Arc<RwLock<SecretStore>>,
    pub(super) webhook_client: super::webhook::WebhookClient,
    pub(super) audit_log: AuditLog,
    pub(super) event_store: EventStore,
    pub(super) flake_watcher: super::flake_watch::FlakeWatcher,
}

impl ApplyPipeline {
    /// Apply `flake_ref` as `actor`, changing the watch as `watch` says.
    /// Progress goes to `send`; returns the recorded revision, or why it was
    /// not recorded.
    #[tracing::instrument(name = "apply", skip_all, fields(%flake_ref, %actor))]
    pub async fn run<F, Fut>(
        &self,
        flake_ref: &str,
        actor: &str,
        watch: WatchChange,
        send: F,
    ) -> Result<u64, String>
    where
        F: Fn(u64, ApplyStatus, String) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        send(0, ApplyInProgress, format!("Evaluating {flake_ref}")).await;
        let evaluated = super::nix::eval_flake(flake_ref)
            .await
            .map_err(|e| e.to_string())?;
        if let Err(errors) = crate::config::validate(&evaluated.config) {
            return Err(format!("validation failed: {}", errors.join("; ")));
        }
        let raft_state = &self.raft_state;
        let previous = raft_state.current_config().await;
        let previous_config = previous.as_ref().and_then(|r| r.config().ok());
        let admission = super::admission::admit(
            &self.webhook_client,
            &evaluated.config,
            previous
                .as_ref()
                .zip(previous_config.as_ref())
                .map(|(r, c)| (r.revision, c)),
            super::admission::Request {
                actor,
                flake_ref: &evaluated.locked_ref,
                dry_run: false,
            },
        )
        .await;
        if !admission.admitted() {
            let reason = admission.errors.join("; ");
            self.audit_log
                .record(
                    actor,
                    AuditAction::Apply,
                    flake_ref,
                    &format!("admission rejected: {reason}"),
                    AuditOutcome::Denied,
                )
                .await;
            self.event_store
                .emit_kind(
                    "config.rejected",
                    EventLevel::Warning,
                    EventCategory::Configuration,
                    None,
                    None,
                    &format!("{actor} applying {flake_ref}: {reason}"),
                )
                .await;
            return Err(format!("admission rejected the configuration: {reason}"));
        }
        for warning in admission
            .warnings
            .into_iter()
            .chain(super::secrets::missing_secret_warnings(&evaluated.config, raft_state).await)
        {
            send(0, ApplyInProgress, format!("Warning: {warning}")).await;
        }

        let pinned = {
            let previous = raft_state.current_config().await;
            let secrets = raft_state.secrets().await;
            let store = self.secret_store.read().await;
            super::images::pin_images(
                &evaluated.config,
                previous.as_ref(),
                &secrets,
                &store,
                |message| send(0, ApplyInProgress, message),
            )
            .await
        };
        let pinned = pinned.map_err(|e| e.to_string())?;
        for warning in pinned.warnings {
            send(0, ApplyInProgress, format!("Warning: {warning}")).await;
        }

        let closures =
            super::api::build_service_closures(&evaluated.locked_ref, &self.gcroots, &send)
                .await
                .map_err(|e| e.to_string())?;

        let started = matches!(watch, WatchChange::Start(_));
        let watch = match watch {
            WatchChange::Stop => None,
            WatchChange::Start(watch) => Some(watch),
            WatchChange::Keep(watch) => {
                if raft_state.flake_watch().await.as_ref() != Some(&watch) {
                    return Err(
                        "the flake watch was stopped or changed while this revision built".into(),
                    );
                }
                Some(watch)
            }
        };
        let revision = raft_state
            .apply_config(Command::ApplyConfig {
                flake_ref: evaluated.locked_ref.clone(),
                config_json: evaluated.json,
                applied_at: super::api::unix_now(),
                applied_by: actor.to_string(),
                rollback_of: None,
                closures,
                images: pinned.images,
                watch,
            })
            .await
            .map_err(|e| format!("cannot record configuration: {e}"))?;
        super::autoscaler::settle_overrides(
            raft_state,
            previous_config.as_ref(),
            &evaluated.config,
        )
        .await;
        self.controller.trigger();
        super::api::prune_gcroots(&self.gcroots, &raft_state.config_revisions().await).await;
        if started {
            // Pick up the new watch's interval. (Not for the watcher's own
            // revisions: that would queue a check behind the current one.)
            self.flake_watcher.check_now();
        }
        send(
            revision,
            ApplyInProgress,
            format!("Recorded revision {revision} ({})", evaluated.locked_ref),
        )
        .await;
        Ok(revision)
    }
}
