//! Helpers shared by the workflow tests.

use std::net::SocketAddr;
use std::time::Duration;

use ekafleet::proto::RaftStatusRequest;
use ekafleet::proto::fleet_control_client::FleetControlClient;
use tonic::transport::Endpoint;

/// Wait until the server at `grpc` knows a Raft leader.
///
/// A server accepts connections before it has elected itself (or learned of)
/// a leader, and refuses writes until then.
pub async fn wait_for_leader(grpc: SocketAddr, ca_pem: &str, token: &str) {
    let tls = ekafleet::agent::bootstrap::tls_config(&grpc.to_string(), ca_pem);
    let bearer: tonic::metadata::MetadataValue<_> = format!("Bearer {token}").parse().unwrap();
    for _ in 0..300 {
        if let Ok(channel) = Endpoint::from_shared(format!("https://{grpc}"))
            .unwrap()
            .tls_config(tls.clone())
            .unwrap()
            .connect()
            .await
        {
            let bearer = bearer.clone();
            #[allow(clippy::result_large_err)]
            let mut client =
                FleetControlClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
                    req.metadata_mut().insert("authorization", bearer.clone());
                    Ok(req)
                });
            if let Ok(status) = client.raft_status(RaftStatusRequest {}).await
                && status.into_inner().leader_id != 0
            {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server at {grpc} never knew a leader");
}
