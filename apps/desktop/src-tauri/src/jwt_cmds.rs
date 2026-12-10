//! JWT attacks: forge variants of a token and replay them in place of the original.

use std::sync::Arc;

use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::jwt_attack::{
    JwtAttackReport, JwtForgeOptions, JwtForgeResult, JwtVariant, forge_jwt_variants,
    run_jwt_attack,
};

use crate::DesktopState;
use crate::repeater_cmds::WireRequest;

const MAX_VARIANTS: usize = 64;

#[tauri::command]
pub(crate) fn jwt_forge(token: String, options: JwtForgeOptions) -> Result<JwtForgeResult, String> {
    forge_jwt_variants(&token, &options)
}

/// Send `request` once per variant with `token` replaced, plus the valid token and a
/// tampered-signature control. Accepted variants are stored as findings.
#[tauri::command]
pub(crate) async fn jwt_attack(
    state: tauri::State<'_, Arc<DesktopState>>,
    request: WireRequest,
    token: String,
    variants: Vec<JwtVariant>,
) -> Result<JwtAttackReport, String> {
    if variants.is_empty() || variants.len() > MAX_VARIANTS {
        return Err(format!("Send 1 to {MAX_VARIANTS} variants."));
    }
    let policy = state.scope.lock().await.for_operator();
    let pacer = state.pacer.lock().await.clone();
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &state.store,
        blobs: Some(&state.blobs),
        bus: Some(&state.bus),
    };
    let report = run_jwt_attack(
        &request.into_audit()?,
        &token,
        &variants,
        ctx,
        &AttackControl::default(),
    )
    .await;
    match report.error {
        Some(error) => Err(error),
        None => Ok(report),
    }
}
