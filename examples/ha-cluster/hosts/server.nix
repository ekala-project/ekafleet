# A control-plane server: one of the cluster's three Raft servers.
#
# `cluster` is ../cluster.nix; the host name picks this server's entry.
# server1 creates the cluster's keys on its first start. server2 and server3
# start from a sealed bundle of them exported from server1 (see the
# README), so all three issue identities under the same root.
cluster:
{ config, lib, ... }:

let
  me = cluster.servers.${config.networking.hostName};
  secrets = "/var/lib/ekafleet-secrets";
in
{
  services.ekafleet.server = {
    enable = true;
    inherit (cluster) domain;
    nodeId = me.id;
    # Every server, this one included. Read on a server's first start only;
    # later changes go through `ekafleet raft add` / `raft remove`.
    peers = lib.mapAttrs' (
      _: server: lib.nameValuePair (toString server.id) "${server.address}:7400"
    ) cluster.servers;
    # The bootstrap admin token, the same on every server. Root-only; the
    # unit reads it as a systemd credential.
    tokenFile = "${secrets}/admin-token";
  }
  // lib.optionalAttrs (me.id != 1) {
    keyBundleFile = "${secrets}/key-bundle";
    keyBundlePassphraseFile = "${secrets}/key-bundle-passphrase";
  };

  # 7400: gRPC (CLI, agents, Raft between servers). 7402: REST API.
  networking.firewall.allowedTCPPorts = [
    7400
    7402
  ];

  # The leader evaluates and builds the fleet flake.
  nix.settings.experimental-features = [
    "nix-command"
    "flakes"
  ];

  systemd.tmpfiles.rules = [ "d ${secrets} 0700 root root -" ];
}
