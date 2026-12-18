# A worker: runs the fleet's services.
#
# `cluster` is ../cluster.nix. The agent is given every server and follows
# whichever is the Raft leader. It joins once with a one-time join token
# (`ekafleet token create --type agent --node <host name>`), exchanged for a
# node identity it renews from then on.
cluster:
{ config, lib, ... }:

let
  secrets = "/var/lib/ekafleet-secrets";
in
{
  services.ekafleet.agent = {
    enable = true;
    inherit (cluster) domain;
    nodeName = config.networking.hostName;
    serverAddr = lib.concatMapStringsSep "," (server: "${server.address}:7400") (
      lib.attrValues cluster.servers
    );
    # The fleet CA certificate (/var/lib/ekafleet-ca/ca-cert.pem on any
    # server): agents trust only servers it issued for.
    caCert = "${secrets}/ca.pem";
    # Used only until the node has its identity; delete it afterwards.
    joinTokenFile = "${secrets}/join-token";
  };

  systemd.tmpfiles.rules = [ "d ${secrets} 0700 root root -" ];
}
