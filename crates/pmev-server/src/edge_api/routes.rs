//! Edge HTTP routes and request metrics.

use super::attachments::kproof_chunk;
use super::claim::{claim, withdraw};
use super::heartbeat::heartbeat;
use super::leases::{decline, renew, start};
use super::progress::{me, PATH_ME};
use super::submission::submit_result;
use super::{r2_upload, EdgeError, Shared};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use pmev_contract::edge_v2::{
    EdgeErrorCode, PATH_CLAIM, PATH_CLAIM_WITHDRAW, PATH_DECLINE, PATH_HEARTBEAT,
    PATH_KPROOF_CHUNK, PATH_KPROOF_UPLOAD_COMPLETE, PATH_KPROOF_UPLOAD_TICKET, PATH_RENEW,
    PATH_START, PATH_SUBMIT_RESULT,
};

pub(super) fn router(edge: Shared) -> Router {
    let error =
        |status| move || async move { EdgeError::new(status, EdgeErrorCode::InvalidRequest) };
    let no_method = error(StatusCode::METHOD_NOT_ALLOWED);
    let mut routes = Router::new();
    if edge.r2_uploads.is_some() {
        routes = routes
            .route(
                PATH_KPROOF_UPLOAD_TICKET,
                post(r2_upload::ticket).fallback(no_method),
            )
            .route(
                PATH_KPROOF_UPLOAD_COMPLETE,
                post(r2_upload::complete).fallback(no_method),
            );
    }
    routes
        .route(PATH_HEARTBEAT, post(heartbeat).fallback(no_method))
        .route(PATH_ME, post(me).fallback(no_method))
        .route(PATH_CLAIM, post(claim).fallback(no_method))
        .route(PATH_CLAIM_WITHDRAW, post(withdraw).fallback(no_method))
        .route(PATH_START, post(start).fallback(no_method))
        .route(PATH_RENEW, post(renew).fallback(no_method))
        .route(PATH_DECLINE, post(decline).fallback(no_method))
        .route(PATH_KPROOF_CHUNK, post(kproof_chunk).fallback(no_method))
        .route(PATH_SUBMIT_RESULT, post(submit_result).fallback(no_method))
        .fallback(error(StatusCode::NOT_FOUND))
        .layer(from_fn_with_state(edge.clone(), count))
        .with_state(edge)
}

async fn count(State(edge): State<Shared>, request: Request, next: Next) -> Response {
    let endpoint = match request.uri().path() {
        PATH_HEARTBEAT => "heartbeat",
        PATH_ME => "me",
        PATH_CLAIM => "claim",
        PATH_CLAIM_WITHDRAW => "claim_withdraw",
        PATH_START => "start",
        PATH_RENEW => "renew",
        PATH_DECLINE => "decline",
        PATH_KPROOF_CHUNK => "kproof_chunk",
        PATH_KPROOF_UPLOAD_TICKET => "kproof_upload_ticket",
        PATH_KPROOF_UPLOAD_COMPLETE => "kproof_upload_complete",
        PATH_SUBMIT_RESULT => "submit_result",
        _ => "other",
    };
    let response = next.run(request).await;
    if edge.r2_uploads.is_some()
        && matches!(endpoint, "kproof_upload_ticket" | "kproof_upload_complete")
        && !response.status().is_success()
    {
        edge.metrics.r2_upload_errors.add(1);
    }
    edge.metrics
        .request("edge", endpoint, response.status().as_u16());
    response
}
