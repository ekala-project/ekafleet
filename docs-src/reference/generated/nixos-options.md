# NixOS Module Options

<!-- Generated from nix/module.nix by `nix run .#update-options-docs`. Do not edit. -->

Every option of the NixOS module (`services.ekafleet.*`). The
[NixOS Module](../nixos-module.md) page explains how they fit
together.

## services\.ekafleet\.agent\.enable



Whether to enable ekafleet agent (data plane)\.



*Type:*
boolean



*Default:*

```nix
false
```



*Example:*

```nix
true
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.package



The ekafleet package to use\.



*Type:*
package



*Default:*

```nix
pkgs.ekaos-fleet
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.caCert

Path to CA certificate PEM for TLS verification\.



*Type:*
null or absolute path



*Default:*

```nix
null
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.dataDir



Data directory for persistent state\.



*Type:*
absolute path



*Default:*

```nix
"/var/lib/ekafleet"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.dns\.enable



Answer DNS for the fleet domain: ` <service>.service.<domain> `
(mesh addresses of nodes with healthy replicas, plus SRV records
with the service port) and ` <node>.node.<domain> `\. Services in a
namespace resolve against a listener on their bridge gateway that
also sees the namespace’s own services\. Other names are forwarded
upstream\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.dns\.configureResolver



Put the agent first in the host’s nameservers so local programs
resolve fleet names\. Requires ` listen ` on port 53 of 127\.0\.0\.1\.
Off by default with systemd-resolved, which would otherwise
forward every query to the agent and back\.



*Type:*
boolean



*Default:*

```nix
!config.services.resolved.enable
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.dns\.listen



Address of the host DNS listener\.



*Type:*
string



*Default:*

```nix
"127.0.0.1:53"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.dns\.upstream



Resolvers for names outside the fleet domain\. Empty uses the
nameservers in /etc/resolv\.conf (other than the agent itself)\.



*Type:*
list of string



*Default:*

```nix
[ ]
```



*Example:*

```nix
[
  "1.1.1.1"
  "9.9.9.9:53"
]
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.domain



SPIFFE trust domain for fleet identities\.



*Type:*
string



*Default:*

```nix
"fleet.internal"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.hostKeyFile



The node’s ` ssh-ed25519 ` host key\. When joining, the agent signs
with it, so a join token bound to this host
(` ekafleet token create --host-key `) works only here\. A missing
key is fine for unbound tokens\.



*Type:*
string



*Default:*

```nix
"/etc/ssh/ssh_host_ed25519_key"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.joinTokenFile



File holding a one-time join token for this node, created with
` ekafleet token create --type agent --node <nodeName> `\. Used only
while the agent has no valid node SVID; it may be deleted after
the first successful start\. Requires ` caCert `\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"/run/keys/ekafleet-join-token"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.keepGenerations



Number of most-recent system generations to keep after each
activation\. Older generations are deleted so long-lived fleets do
not fill the disk\. Set to 0 to disable count-based pruning\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.keepGenerationsDays



Delete system generations older than this many days after each
activation\. ` null ` disables age-based pruning\. Combined with
` keepGenerations `, a generation is removed only if it is outside
both bounds\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.mesh\.enable



Join the fleet’s WireGuard mesh: the server assigns this node an
address in 10\.100\.0\.0/16 and distributes signed peer
advertisements between nodes\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.mesh\.advertiseAddr



Address other nodes reach this node’s mesh port on\. Defaults to
the local address the agent uses to reach the server\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"203.0.113.10"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.mesh\.openFirewall



Open the mesh port in the firewall\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.mesh\.port



UDP port of the WireGuard mesh interface\.



*Type:*
16 bit unsigned integer; between 0 and 65535 (both inclusive)



*Default:*

```nix
51820
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.mesh\.trustInterface



Trust the ` wg-fleet ` interface in the firewall, so fleet nodes
reach each other’s service ports over the mesh (fleet DNS
addresses, ingress backends)\. Only nodes holding a mesh key
advertised under a node SVID can send on it\. When disabled,
open service ports with
` networking.firewall.interfaces.wg-fleet.allowedTCPPorts `\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.nodeName



This node’s fleet name\. Must match the node’s ` machines.<name> `
entry in the fleet config; it is the ` <name> ` in the node SVID
` spiffe://<domain>/agent/<name> `\.



*Type:*
string



*Default:*

```nix
config.networking.hostName
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.proxyListen



Listen address of the ingress proxy\.



*Type:*
string



*Default:*

```nix
"0.0.0.0:8080"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.proxyOpenFirewall



Open the ingress proxy’s ports (HTTP, and HTTPS when
` proxyTlsListen ` is set) in the firewall\. Enable on nodes that
serve ` ingress ` routes\. Ports of ` tcpPort ` routes are not opened;
add them to ` networking.firewall.allowedTCPPorts `\.



*Type:*
boolean



*Default:*

```nix
false
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.proxyTlsListen



HTTPS listen address of the ingress proxy, for routes with ` tls `\.
When set, plain-HTTP requests for those routes are redirected
here\. Unset: TLS routes are served over plain HTTP\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"0.0.0.0:443"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.agent\.serverAddr



Server address to join\.



*Type:*
string

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.otlp\.caCert



PEM bundle of CA certificates trusted for an ` https:// ` collector,
in addition to the system roots\. Passed with systemd
` LoadCredential `\.



*Type:*
null or absolute path



*Default:*

```nix
null
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.otlp\.endpoint



OpenTelemetry collector the server, agent and proxy units on this
host export their traces to over OTLP\. Each unit reports itself as
` service.name ` ` ekafleet-server `, ` ekafleet-agent ` or
` ekafleet-proxy `\. The base URL of the collector: for
` http/protobuf `, spans are POSTed to ` <endpoint>/v1/traces `\. Null
exports nothing\. It lands in the world-readable store, so it may
not carry credentials: put those in ` headersFile `\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"http://otel-collector.internal:4317"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.otlp\.headersFile



File of headers sent with every export, typically the collector’s
credentials: ` name=value ` pairs, one per line or comma-separated,
with values percent-encoded as in ` OTEL_EXPORTER_OTLP_HEADERS `\.
Passed with systemd ` LoadCredential `, so it may be readable by
root only\.



*Type:*
null or absolute path



*Default:*

```nix
null
```



*Example:*

```nix
"/run/keys/otlp-headers"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.otlp\.protocol



OTLP transport: gRPC (port 4317 by convention) or protobuf over HTTP (4318)\.



*Type:*
one of “grpc”, “http/protobuf”



*Default:*

```nix
"grpc"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.enable



Whether to enable ekafleet server (control plane)\.



*Type:*
boolean



*Default:*

```nix
false
```



*Example:*

```nix
true
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.package



The ekafleet package to use\.



*Type:*
package



*Default:*

```nix
pkgs.ekaos-fleet
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.caSocketPath



Unix socket of the CA signer\. Only members of the ` ekafleet-ca `
group (the server user) can connect\.



*Type:*
string



*Default:*

```nix
"/run/ekafleet-ca/ca.sock"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.dataDir



Data directory for control-plane state\. Must be under ` /var/lib/ `
(it is the unit’s systemd StateDirectory)\. Kept separate from the
agent’s ` /var/lib/ekafleet ` so a combined server+agent node never
shares key material between the two users\.



*Type:*
absolute path



*Default:*

```nix
"/var/lib/ekafleet-server"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.domain



SPIFFE trust domain for fleet identities\.



*Type:*
string



*Default:*

```nix
"fleet.internal"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.federationListen



Address where federation peers fetch this cluster’s trust bundles
and exported services over mutual TLS\. ` null ` disables it\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"0.0.0.0:7404"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.flakeWebhookSecretFile



File holding the shared secret GitHub (` X-Hub-Signature-256 `) and
GitLab (` X-Gitlab-Token `) push webhooks prove themselves with to
` POST /v1/flake-watch/check `, so a push applies a watched flake
(` ekafleet apply --watch-flake `) at once\. Passed with systemd
` LoadCredential `, so it may be readable by root only\. Without it,
only Deploy bearer tokens can ask for a check\.



*Type:*
null or absolute path



*Default:*

```nix
null
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.grpcListen



gRPC listen address\.



*Type:*
string



*Default:*

```nix
"0.0.0.0:7400"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.httpListen



HTTP API listen address\.



*Type:*
string



*Default:*

```nix
"0.0.0.0:7402"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.httpTls\.enable



Serve the REST API (` httpListen `) over HTTPS\. It carries bearer
tokens, so turn this off only behind a TLS-terminating proxy on
the same host\. Without ` certFile ` the API presents the server
SVID, which verifies against the fleet CA under the name
` ekafleet ` (e\.g\. ` curl --cacert ca.pem --connect-to ekafleet:7402:<host>:7402 https://ekafleet:7402/health `)\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.httpTls\.certFile



Certificate chain (PEM) for the REST API instead of the server
SVID, so browsers and Prometheus verify it by hostname\. It is
read in place and reloaded when it changes; it and ` keyFile `
must be readable by the ` ekafleet ` user (with ACME, set
` security.acme.certs.<name>.group = "ekafleet" `)\.



*Type:*
null or absolute path



*Default:*

```nix
null
```



*Example:*

```nix
"/var/lib/acme/fleet.example.org/fullchain.pem"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.httpTls\.keyFile



Private key (PEM) of ` httpTls.certFile `\.



*Type:*
null or absolute path



*Default:*

```nix
null
```



*Example:*

```nix
"/var/lib/acme/fleet.example.org/key.pem"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.keyBundleFile



A sealed key bundle from ` ekafleet keys export ` on an existing
server: the fleet key, binary cache key, root CA and JWT-SVID key
every server of a cluster shares\. Imported before each start of
the server and CA signer (keys already present are kept; a server
that made its own refuses to start)\. Set it on every server added
to a cluster; the first server needs none\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"/run/keys/ekafleet-key-bundle"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.keyBundlePassphraseFile



File holding the passphrase the key bundle was sealed with\. Both
files are passed with systemd ` LoadCredential `, so they may be
readable by root only\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"/run/keys/ekafleet-key-bundle-passphrase"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.nixBuildTimeout



Timeout in seconds for ` nix build `\. Increase for large or
cache-cold closures\. Set to 0 to use the built-in default\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
600
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.nixCopyTimeout



Timeout in seconds for ` nix-copy-closure `\. Set to 0 to use the
built-in default\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
300
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.nixEvalTimeout



Timeout in seconds for ` nix eval ` of the fleet configuration\.
Set to 0 to use the built-in default\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
120
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.nixOptions



Extra ` nix.conf `-style options passed through to every server-side
Nix invocation as ` --option <name> <value> ` (e\.g\. extra
substituters, trusted public keys, or
` allow-import-from-derivation `)\.



*Type:*
attribute set of string



*Default:*

```nix
{ }
```



*Example:*

```nix
{
  substituters = "https://cache.example.org";
  trusted-public-keys = "cache.example.org:AAAA...";
}
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.nodeEvictionTimeout



Seconds a node may go without a heartbeat before the leader
evicts it and reschedules its services\. Agents heartbeat every
5s and show unhealthy after 15s; the minimum is 30\. Give every
server of a cluster the same value\.



*Type:*
integer between 30 and 86400 (both inclusive)



*Default:*

```nix
300
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.nodeId



This server’s Raft node id, unique among the servers\.



*Type:*
positive integer, meaning >0



*Default:*

```nix
1
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.peers



The servers of a new HA cluster by node id, this one included: the
gRPC addresses the servers reach each other on\. Read on first boot
only; change membership afterwards with ` ekafleet raft add/remove `\.
Empty runs a single server\.



*Type:*
attribute set of string



*Default:*

```nix
{ }
```



*Example:*

```nix
{
  "1" = "10.0.0.1:7400";
  "2" = "10.0.0.2:7400";
  "3" = "10.0.0.3:7400";
}
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.raftAddr



The gRPC address (` host:port `) other servers and agents reach this
server on\. Defaults to this server’s entry in ` peers `, else
` grpcListen ` with an unspecified host replaced by the hostname\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"10.0.0.1:7400"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.sealPassphraseFile



File holding the passphrase that seals key material at rest (CA
keys in the CA signer; fleet key and Raft keys in the server)\.
Passed to both units with systemd ` LoadCredential `, so it may be
readable by root only\. When ` null `, keys are written unsealed and
a warning is logged\.



*Type:*
null or string



*Default:*

```nix
null
```



*Example:*

```nix
"/run/keys/ekafleet-seal"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)



## services\.ekafleet\.server\.tokenFile



File holding the initial admin bearer token (e\.g\. from
` ekafleet token create `)\. Passed to the server with systemd
` LoadCredential `, so it may be readable by root only; it never
appears in the Nix store or on the command line\.



*Type:*
string



*Example:*

```nix
"/run/keys/ekafleet-admin-token"
```

*Declared by:*
 - [nix/module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/module.nix)


