{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.ekafleet;
in
{
  imports = [
    (lib.mkRemovedOptionModule [
      "services"
      "ekafleet"
      "agent"
      "workloadApiSocketPath"
    ] "The agent serves the SPIFFE Workload API itself at /run/ekafleet/workload-api.sock.")
  ];

  options.services.ekafleet = {
    server = {
      enable = lib.mkEnableOption "ekafleet server (control plane)";

      package = lib.mkOption {
        type = lib.types.package;
        default = pkgs.ekaos-fleet;
        description = "The ekafleet package to use.";
      };

      tokenFile = lib.mkOption {
        type = lib.types.str;
        example = "/run/keys/ekafleet-admin-token";
        description = ''
          File holding the initial admin bearer token (e.g. from
          `ekafleet token create`). Passed to the server with systemd
          `LoadCredential`, so it may be readable by root only; it never
          appears in the Nix store or on the command line.
        '';
      };

      dataDir = lib.mkOption {
        type = lib.types.path;
        default = "/var/lib/ekafleet-server";
        description = ''
          Data directory for control-plane state. Must be under `/var/lib/`
          (it is the unit's systemd StateDirectory). Kept separate from the
          agent's `/var/lib/ekafleet` so a combined server+agent node never
          shares key material between the two users.
        '';
      };

      sealPassphraseFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/run/keys/ekafleet-seal";
        description = ''
          File holding the passphrase that seals key material at rest (CA
          keys in the CA signer; fleet key and Raft keys in the server).
          Passed to both units with systemd `LoadCredential`, so it may be
          readable by root only. When `null`, keys are written unsealed and
          a warning is logged.
        '';
      };

      keyBundleFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/run/keys/ekafleet-key-bundle";
        description = ''
          A sealed key bundle from `ekafleet keys export` on an existing
          server: the fleet key, binary cache key, root CA and JWT-SVID key
          every server of a cluster shares. Imported before each start of
          the server and CA signer (keys already present are kept; a server
          that made its own refuses to start). Set it on every server added
          to a cluster; the first server needs none.
        '';
      };

      keyBundlePassphraseFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/run/keys/ekafleet-key-bundle-passphrase";
        description = ''
          File holding the passphrase the key bundle was sealed with. Both
          files are passed with systemd `LoadCredential`, so they may be
          readable by root only.
        '';
      };

      raftAddr = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "10.0.0.1:7400";
        description = ''
          The gRPC address (`host:port`) other servers and agents reach this
          server on. Defaults to this server's entry in `peers`, else
          `grpcListen` with an unspecified host replaced by the hostname.
        '';
      };

      nodeId = lib.mkOption {
        type = lib.types.ints.positive;
        default = 1;
        description = "This server's Raft node id, unique among the servers.";
      };

      peers = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        example = {
          "1" = "10.0.0.1:7400";
          "2" = "10.0.0.2:7400";
          "3" = "10.0.0.3:7400";
        };
        description = ''
          The servers of a new HA cluster by node id, this one included: the
          gRPC addresses the servers reach each other on. Read on first boot
          only; change membership afterwards with `ekafleet raft add/remove`.
          Empty runs a single server.
        '';
      };

      grpcListen = lib.mkOption {
        type = lib.types.str;
        default = "0.0.0.0:7400";
        description = "gRPC listen address.";
      };

      httpListen = lib.mkOption {
        type = lib.types.str;
        default = "0.0.0.0:7402";
        description = "HTTP API listen address.";
      };

      federationListen = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "0.0.0.0:7404";
        description = ''
          Address where federation peers fetch this cluster's trust bundles
          and exported services over mutual TLS. `null` disables it.
        '';
      };

      domain = lib.mkOption {
        type = lib.types.str;
        default = "fleet.internal";
        description = "SPIFFE trust domain for fleet identities.";
      };

      caSocketPath = lib.mkOption {
        type = lib.types.str;
        default = "/run/ekafleet-ca/ca.sock";
        description = ''
          Unix socket of the CA signer. Only members of the `ekafleet-ca`
          group (the server user) can connect.
        '';
      };

      httpTls = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = ''
            Serve the REST API (`httpListen`) over HTTPS. It carries bearer
            tokens, so turn this off only behind a TLS-terminating proxy on
            the same host. Without `certFile` the API presents the server
            SVID, which verifies against the fleet CA under the name
            `ekafleet` (e.g. `curl --cacert ca.pem --connect-to
            ekafleet:7402:<host>:7402 https://ekafleet:7402/health`).
          '';
        };

        certFile = lib.mkOption {
          type = lib.types.nullOr lib.types.path;
          default = null;
          example = "/var/lib/acme/fleet.example.org/fullchain.pem";
          description = ''
            Certificate chain (PEM) for the REST API instead of the server
            SVID, so browsers and Prometheus verify it by hostname. It is
            read in place and reloaded when it changes; it and `keyFile`
            must be readable by the `ekafleet` user (with ACME, set
            `security.acme.certs.<name>.group = "ekafleet"`).
          '';
        };

        keyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.path;
          default = null;
          example = "/var/lib/acme/fleet.example.org/key.pem";
          description = "Private key (PEM) of `httpTls.certFile`.";
        };
      };

      nodeEvictionTimeout = lib.mkOption {
        type = lib.types.ints.between 30 86400;
        default = 300;
        description = ''
          Seconds a node may go without a heartbeat before the leader
          evicts it and reschedules its services. Agents heartbeat every
          5s and show unhealthy after 15s; the minimum is 30. Give every
          server of a cluster the same value.
        '';
      };

      flakeWebhookSecretFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = ''
          File holding the shared secret GitHub (`X-Hub-Signature-256`) and
          GitLab (`X-Gitlab-Token`) push webhooks prove themselves with to
          `POST /v1/flake-watch/check`, so a push applies a watched flake
          (`ekafleet apply --watch-flake`) at once. Passed with systemd
          `LoadCredential`, so it may be readable by root only. Without it,
          only Deploy bearer tokens can ask for a check.
        '';
      };

      oidc = {
        issuer = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          example = "https://idp.example.org/realms/fleet";
          description = ''
            OpenID Connect issuer URL (`https://`), exactly as its ID tokens
            name it. Setting it enables single sign-on: `ekafleet login`
            trades an ID token from this provider for a short-lived ACL
            token whose role and namespace come from `roleMappings`. The
            server fetches the provider's discovery document and signing
            keys over HTTPS.
          '';
        };

        clientId = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          example = "ekafleet";
          description = ''
            OAuth client ID `ekafleet login` signs in as: a public client
            (no secret) allowed the device authorization grant and/or the
            authorization code flow with PKCE and a `http://127.0.0.1`
            redirect.
          '';
        };

        audiences = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Audiences an ID token may be for. Empty means the client ID.";
        };

        scopes = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          example = [
            "openid"
            "email"
            "groups"
          ];
          description = ''
            Scopes `ekafleet login` asks for. Empty means `openid profile
            email`; `openid` is always asked for.
          '';
        };

        tokenTtl = lib.mkOption {
          type = lib.types.str;
          default = "8h";
          example = "1h";
          description = "Lifetime of the ACL token a login mints (1m to 7d).";
        };

        caCertFile = lib.mkOption {
          type = lib.types.nullOr lib.types.path;
          default = null;
          description = ''
            PEM file of CA certificates to trust for the identity provider,
            besides the system roots. Passed with systemd `LoadCredential`.
          '';
        };

        roleMappings = lib.mkOption {
          type = lib.types.listOf (
            lib.types.submodule {
              options = {
                claim = lib.mkOption {
                  type = lib.types.str;
                  example = "groups";
                  description = ''
                    The ID token claim, by name or as a dotted path into
                    nested objects (`realm_access.roles`).
                  '';
                };
                value = lib.mkOption {
                  type = lib.types.str;
                  example = "fleet-admins";
                  description = "The value the claim must be, or a list holding it.";
                };
                role = lib.mkOption {
                  type = lib.types.enum [
                    "admin"
                    "operator"
                    "viewer"
                  ];
                  description = "The role of the minted token.";
                };
                namespace = lib.mkOption {
                  type = lib.types.nullOr lib.types.str;
                  default = null;
                  description = "The namespace the token is bound to; `null` is fleet-wide.";
                };
              };
            }
          );
          default = [ ];
          example = [
            {
              claim = "groups";
              value = "fleet-admins";
              role = "admin";
            }
            {
              claim = "groups";
              value = "team-a";
              role = "operator";
              namespace = "team-a";
            }
          ];
          description = ''
            Claim to role rules, tried in order: the first that matches an
            ID token decides its role and namespace, and a login none
            matches is refused. An `email` rule never matches an address
            the provider marks unverified.
          '';
        };
      };

      nixEvalTimeout = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 120;
        description = ''
          Timeout in seconds for `nix eval` of the fleet configuration.
          Set to 0 to use the built-in default.
        '';
      };

      nixBuildTimeout = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 600;
        description = ''
          Timeout in seconds for `nix build`. Increase for large or
          cache-cold closures. Set to 0 to use the built-in default.
        '';
      };

      nixCopyTimeout = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 300;
        description = ''
          Timeout in seconds for `nix-copy-closure`. Set to 0 to use the
          built-in default.
        '';
      };

      nixOptions = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        example = {
          substituters = "https://cache.example.org";
          "trusted-public-keys" = "cache.example.org:AAAA...";
        };
        description = ''
          Extra `nix.conf`-style options passed through to every server-side
          Nix invocation as `--option <name> <value>` (e.g. extra
          substituters, trusted public keys, or
          `allow-import-from-derivation`).
        '';
      };
    };

    agent = {
      enable = lib.mkEnableOption "ekafleet agent (data plane)";

      package = lib.mkOption {
        type = lib.types.package;
        default = pkgs.ekaos-fleet;
        description = "The ekafleet package to use.";
      };

      serverAddr = lib.mkOption {
        type = lib.types.str;
        description = "Server address to join.";
      };

      nodeName = lib.mkOption {
        type = lib.types.str;
        default = config.networking.hostName;
        defaultText = lib.literalExpression "config.networking.hostName";
        description = ''
          This node's fleet name. Must match the node's `machines.<name>`
          entry in the fleet config; it is the `<name>` in the node SVID
          `spiffe://<domain>/agent/<name>`.
        '';
      };

      joinTokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/run/keys/ekafleet-join-token";
        description = ''
          File holding a one-time join token for this node, created with
          `ekafleet token create --type agent --node <nodeName>`. Used only
          while the agent has no valid node SVID; it may be deleted after
          the first successful start. Requires `caCert`.
        '';
      };

      hostKeyFile = lib.mkOption {
        type = lib.types.str;
        default = "/etc/ssh/ssh_host_ed25519_key";
        description = ''
          The node's `ssh-ed25519` host key. When joining, the agent signs
          with it, so a join token bound to this host
          (`ekafleet token create --host-key`) works only here. A missing
          key is fine for unbound tokens.
        '';
      };

      dataDir = lib.mkOption {
        type = lib.types.path;
        default = "/var/lib/ekafleet";
        description = "Data directory for persistent state.";
      };

      domain = lib.mkOption {
        type = lib.types.str;
        default = "fleet.internal";
        description = "SPIFFE trust domain for fleet identities.";
      };

      caCert = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = "Path to CA certificate PEM for TLS verification.";
      };

      proxyListen = lib.mkOption {
        type = lib.types.str;
        default = "0.0.0.0:8080";
        description = "Listen address of the ingress proxy.";
      };

      proxyTlsListen = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "0.0.0.0:443";
        description = ''
          HTTPS listen address of the ingress proxy, for routes with `tls`.
          When set, plain-HTTP requests for those routes are redirected
          here. Unset: TLS routes are served over plain HTTP.
        '';
      };

      proxyOpenFirewall = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Open the ingress proxy's ports (HTTP, and HTTPS when
          `proxyTlsListen` is set) in the firewall. Enable on nodes that
          serve `ingress` routes. Ports of `tcpPort` routes are not opened;
          add them to `networking.firewall.allowedTCPPorts`.
        '';
      };

      keepGenerations = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 10;
        description = ''
          Number of most-recent system generations to keep after each
          activation. Older generations are deleted so long-lived fleets do
          not fill the disk. Set to 0 to disable count-based pruning.
        '';
      };

      keepGenerationsDays = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = ''
          Delete system generations older than this many days after each
          activation. `null` disables age-based pruning. Combined with
          `keepGenerations`, a generation is removed only if it is outside
          both bounds.
        '';
      };

      mesh = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = ''
            Join the fleet's WireGuard mesh: the server assigns this node an
            address in 10.100.0.0/16 and distributes signed peer
            advertisements between nodes.
          '';
        };

        advertiseAddr = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          example = "203.0.113.10";
          description = ''
            Address other nodes reach this node's mesh port on. Defaults to
            the local address the agent uses to reach the server.
          '';
        };

        port = lib.mkOption {
          type = lib.types.port;
          default = 51820;
          description = "UDP port of the WireGuard mesh interface.";
        };

        openFirewall = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Open the mesh port in the firewall.";
        };

        trustInterface = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = ''
            Trust the `wg-fleet` interface in the firewall, so fleet nodes
            reach each other's service ports over the mesh (fleet DNS
            addresses, ingress backends). Only nodes holding a mesh key
            advertised under a node SVID can send on it. When disabled,
            open service ports with
            `networking.firewall.interfaces.wg-fleet.allowedTCPPorts`.
          '';
        };
      };

      dns = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = ''
            Answer DNS for the fleet domain: `<service>.service.<domain>`
            (mesh addresses of nodes with healthy replicas, plus SRV records
            with the service port) and `<node>.node.<domain>`. Services in a
            namespace resolve against a listener on their bridge gateway that
            also sees the namespace's own services. Other names are forwarded
            upstream.
          '';
        };

        listen = lib.mkOption {
          type = lib.types.str;
          default = "127.0.0.1:53";
          description = "Address of the host DNS listener.";
        };

        upstream = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          example = [
            "1.1.1.1"
            "9.9.9.9:53"
          ];
          description = ''
            Resolvers for names outside the fleet domain. Empty uses the
            nameservers in /etc/resolv.conf (other than the agent itself).
          '';
        };

        configureResolver = lib.mkOption {
          type = lib.types.bool;
          default = !config.services.resolved.enable;
          defaultText = lib.literalExpression "!config.services.resolved.enable";
          description = ''
            Put the agent first in the host's nameservers so local programs
            resolve fleet names. Requires `listen` on port 53 of 127.0.0.1.
            Off by default with systemd-resolved, which would otherwise
            forward every query to the agent and back.
          '';
        };
      };
    };
  };

  config = lib.mkMerge [
    # ── Server-side: ca-signer + server ──────────────────────────────
    #
    # Two static users with disjoint state:
    #   ekafleet-ca  /var/lib/ekafleet-ca (CA keys), /run/ekafleet-ca/ca.sock
    #   ekafleet     cfg.server.dataDir, connects to ca.sock via the
    #                ekafleet-ca group
    # The agent (root) owns /var/lib/ekafleet and /run/ekafleet.
    (lib.mkIf cfg.server.enable (
      let
        sealEnv = lib.optionalAttrs (cfg.server.sealPassphraseFile != null) {
          EKAFLEET_SEAL_PASSPHRASE_FILE = "%d/seal-passphrase";
        };
        sealCredentials = lib.optional (
          cfg.server.sealPassphraseFile != null
        ) "seal-passphrase:${cfg.server.sealPassphraseFile}";
        hasKeyBundle = cfg.server.keyBundleFile != null;
        keyBundleCredentials = lib.optionals hasKeyBundle [
          "key-bundle:${cfg.server.keyBundleFile}"
          "key-bundle-passphrase:${cfg.server.keyBundlePassphraseFile}"
        ];
        importKeys =
          scope: dir:
          "${cfg.server.package}/bin/ekafleet keys import --bundle %d/key-bundle --passphrase-file %d/key-bundle-passphrase --data-dir ${dir} --scope ${scope} --domain ${cfg.server.domain}";
        oidc = cfg.server.oidc;
        oidcEnabled = oidc.issuer != null;
        # `CLAIM=VALUE:ROLE[@NAMESPACE]`, as `--oidc-role-mapping` takes it.
        roleMapping =
          m: "${m.claim}=${m.value}:${m.role}${lib.optionalString (m.namespace != null) "@${m.namespace}"}";
        # systemd expands `%` specifiers in Environment=.
        systemdEnv = lib.replaceStrings [ "%" ] [ "%%" ];
        oidcEnv = lib.optionalAttrs oidcEnabled (
          {
            EKAFLEET_OIDC_ISSUER = systemdEnv oidc.issuer;
            EKAFLEET_OIDC_CLIENT_ID = systemdEnv oidc.clientId;
            EKAFLEET_OIDC_TOKEN_TTL = oidc.tokenTtl;
            EKAFLEET_OIDC_ROLE_MAPPINGS = systemdEnv (
              lib.concatMapStringsSep ";" roleMapping oidc.roleMappings
            );
          }
          // lib.optionalAttrs (oidc.audiences != [ ]) {
            EKAFLEET_OIDC_AUDIENCES = systemdEnv (lib.concatStringsSep "," oidc.audiences);
          }
          // lib.optionalAttrs (oidc.scopes != [ ]) {
            EKAFLEET_OIDC_SCOPES = systemdEnv (lib.concatStringsSep "," oidc.scopes);
          }
          // lib.optionalAttrs (oidc.caCertFile != null) {
            EKAFLEET_OIDC_CA_CERT = "%d/oidc-ca-cert";
          }
        );
      in
      {
        assertions = [
          {
            assertion = lib.hasPrefix "/var/lib/" cfg.server.dataDir;
            message = "services.ekafleet.server.dataDir must be under /var/lib/ (got ${cfg.server.dataDir}).";
          }
          {
            assertion = (cfg.server.keyBundleFile == null) == (cfg.server.keyBundlePassphraseFile == null);
            message = "services.ekafleet.server.keyBundleFile and keyBundlePassphraseFile must be set together.";
          }
          {
            assertion = (cfg.server.httpTls.certFile == null) == (cfg.server.httpTls.keyFile == null);
            message = "services.ekafleet.server.httpTls.certFile and keyFile must be set together.";
          }
          {
            assertion = cfg.server.httpTls.enable || cfg.server.httpTls.certFile == null;
            message = "services.ekafleet.server.httpTls.certFile is set but httpTls.enable is false.";
          }
          {
            assertion = oidcEnabled -> oidc.clientId != null && oidc.roleMappings != [ ];
            message = "services.ekafleet.server.oidc.issuer needs oidc.clientId and at least one oidc.roleMappings entry.";
          }
          {
            assertion = oidcEnabled || (oidc.clientId == null && oidc.roleMappings == [ ]);
            message = "services.ekafleet.server.oidc settings are set but oidc.issuer is not.";
          }
          {
            # The environment joins mappings with ';' and lists with ','.
            assertion =
              lib.all (m: !(lib.hasInfix ";" (roleMapping m)) && !(lib.hasInfix "=" m.claim)) oidc.roleMappings
              && lib.all (a: !(lib.hasInfix "," a)) (oidc.audiences ++ oidc.scopes);
            message = "services.ekafleet.server.oidc: role mappings cannot contain ';' (nor claims '='), audiences and scopes cannot contain ','.";
          }
        ];

        users.users.ekafleet-ca = {
          isSystemUser = true;
          group = "ekafleet-ca";
          description = "ekafleet CA signer";
        };
        users.groups.ekafleet-ca = { };

        users.users.ekafleet = {
          isSystemUser = true;
          group = "ekafleet";
          description = "ekafleet control plane";
        };
        users.groups.ekafleet = { };

        systemd.services.ekafleet-ca-signer = {
          description = "ekafleet CA signer (process-isolated)";
          wantedBy = [ "multi-user.target" ];
          after = [ "local-fs.target" ];

          serviceConfig = {
            Type = "simple";
            Restart = "on-failure";
            RestartSec = 5;

            ExecStart = "${cfg.server.package}/bin/ekafleet ca-signer --data-dir /var/lib/ekafleet-ca --domain ${cfg.server.domain} --socket ${cfg.server.caSocketPath}";
            # Only report started once the socket accepts connections, so the
            # server (ordered after this unit) never races its creation.
            ExecStartPost = "${pkgs.bash}/bin/bash -c 'for _ in $(seq 300); do [ -S ${cfg.server.caSocketPath} ] && exit 0; sleep 0.1; done; exit 1'";

            User = "ekafleet-ca";
            Group = "ekafleet-ca";
            StateDirectory = "ekafleet-ca";
            StateDirectoryMode = "0700";
            # The socket is 0660; the directory admits the group so the
            # server (a member of ekafleet-ca) can reach it.
            RuntimeDirectory = "ekafleet-ca";
            RuntimeDirectoryMode = "0750";
            UMask = "0077";

            # Maximum hardening: no network, no capabilities, restricted syscalls.
            # This process holds the CA private key and nothing else.
            PrivateNetwork = true;
            CapabilityBoundingSet = "";
            MemoryDenyWriteExecute = true;
            NoNewPrivileges = true;
            ProtectSystem = "strict";
            ProtectHome = true;
            PrivateTmp = true;
            PrivateDevices = true;
            RestrictNamespaces = true;
            RestrictRealtime = true;
            IPAddressDeny = "any";
            LoadCredential = sealCredentials ++ keyBundleCredentials;
            ExecStartPre = lib.mkIf hasKeyBundle (importKeys "ca" "/var/lib/ekafleet-ca");
          };

          environment = {
            RUST_LOG = "info";
          }
          // sealEnv;
        };

        systemd.services.ekafleet-server = {
          description = "ekafleet control plane";
          wantedBy = [ "multi-user.target" ];
          after = [
            "network-online.target"
            "ekafleet-ca-signer.service"
          ];
          wants = [ "network-online.target" ];
          requires = [ "ekafleet-ca-signer.service" ];
          # Apply evaluates and builds flakes, and the binary cache reads
          # the store.
          path = [
            config.nix.package
            pkgs.git
          ];

          serviceConfig =
            let
              peersArg =
                lib.optionalString (cfg.server.peers != { })
                  "--peers ${
                    lib.concatStringsSep "," (lib.mapAttrsToList (id: addr: "${id}=${addr}") cfg.server.peers)
                  }";
              federationArg = lib.optionalString (
                cfg.server.federationListen != null
              ) "--federation-listen ${cfg.server.federationListen}";
            in
            {
              Type = "simple";
              Restart = "on-failure";
              RestartSec = 5;

              ExecStart = "${cfg.server.package}/bin/ekafleet server --data-dir ${cfg.server.dataDir} --listen ${cfg.server.grpcListen} --http-listen ${cfg.server.httpListen} --domain ${cfg.server.domain} --ca-socket ${cfg.server.caSocketPath} --node-id ${toString cfg.server.nodeId} ${peersArg} ${
                lib.optionalString (cfg.server.raftAddr != null) "--raft-addr ${cfg.server.raftAddr}"
              } ${federationArg}";

              # The control plane does not hold the CA key (that's in ca-signer).
              User = "ekafleet";
              Group = "ekafleet";
              SupplementaryGroups = [ "ekafleet-ca" ];
              StateDirectory = lib.removePrefix "/var/lib/" cfg.server.dataDir;
              StateDirectoryMode = "0700";
              UMask = "0077";
              ProtectSystem = "strict";
              ProtectHome = true;
              PrivateTmp = true;
              PrivateDevices = true;
              NoNewPrivileges = true;
              MemoryDenyWriteExecute = true;
              RestrictNamespaces = true;
              RestrictRealtime = true;
              LoadCredential = [
                "admin-token:${cfg.server.tokenFile}"
              ]
              ++ lib.optional (
                cfg.server.flakeWebhookSecretFile != null
              ) "flake-webhook-secret:${cfg.server.flakeWebhookSecretFile}"
              ++ lib.optional (oidcEnabled && oidc.caCertFile != null) "oidc-ca-cert:${oidc.caCertFile}"
              ++ sealCredentials
              ++ keyBundleCredentials;
              ExecStartPre = lib.mkIf hasKeyBundle (importKeys "server" cfg.server.dataDir);
            };

          environment = {
            RUST_LOG = "info";
            EKAFLEET_TOKEN_FILE = "%d/admin-token";
            EKAFLEET_NODE_EVICTION_TIMEOUT = toString cfg.server.nodeEvictionTimeout;
            EKAFLEET_HTTP_TLS = lib.boolToString cfg.server.httpTls.enable;
            EKAFLEET_NIX_EVAL_TIMEOUT = toString cfg.server.nixEvalTimeout;
            EKAFLEET_NIX_BUILD_TIMEOUT = toString cfg.server.nixBuildTimeout;
            EKAFLEET_NIX_COPY_TIMEOUT = toString cfg.server.nixCopyTimeout;
            NIX_CONFIG = "extra-experimental-features = nix-command flakes";
            # The service user has no writable home for Nix's caches.
            XDG_CACHE_HOME = "${cfg.server.dataDir}/cache";
          }
          // sealEnv
          // oidcEnv
          // lib.optionalAttrs (cfg.server.httpTls.certFile != null) {
            EKAFLEET_HTTP_TLS_CERT = toString cfg.server.httpTls.certFile;
            EKAFLEET_HTTP_TLS_KEY = toString cfg.server.httpTls.keyFile;
          }
          // lib.optionalAttrs (cfg.server.flakeWebhookSecretFile != null) {
            EKAFLEET_FLAKE_WEBHOOK_SECRET_FILE = "%d/flake-webhook-secret";
          }
          // lib.optionalAttrs (cfg.server.nixOptions != { }) {
            EKAFLEET_NIX_OPTIONS = lib.concatStringsSep ";" (
              lib.mapAttrsToList (name: value: "${name}=${value}") cfg.server.nixOptions
            );
          };
        };
      }
    ))

    # ── Agent-side: agent (incl. SPIFFE Workload API) + proxy ────────
    (lib.mkIf cfg.agent.enable {
      networking.firewall.allowedUDPPorts = lib.mkIf (
        cfg.agent.mesh.enable && cfg.agent.mesh.openFirewall
      ) [ cfg.agent.mesh.port ];
      # Volume migration: agents pull volumes from each other over the mesh
      # (mTLS with node SVIDs; a source serves only the destination the
      # server named).
      networking.firewall.interfaces."wg-fleet".allowedTCPPorts = lib.mkIf cfg.agent.mesh.enable [
        7403
      ];
      networking.firewall.trustedInterfaces = lib.mkIf (
        cfg.agent.mesh.enable && cfg.agent.mesh.trustInterface
      ) [ "wg-fleet" ];
      networking.firewall.allowedTCPPorts = lib.mkIf cfg.agent.proxyOpenFirewall (
        map (listen: lib.toInt (lib.last (lib.splitString ":" listen))) (
          [ cfg.agent.proxyListen ]
          ++ lib.optional (cfg.agent.proxyTlsListen != null) cfg.agent.proxyTlsListen
        )
      );

      # Route keys in /run/ekafleet/ingress-tls are readable by this group.
      # Not "ekafleet-proxy": DynamicUser makes a group of that name.
      users.groups.ekafleet-ingress-tls = { };

      assertions = [
        {
          assertion = cfg.agent.joinTokenFile == null || cfg.agent.caCert != null;
          message = "services.ekafleet.agent.joinTokenFile requires services.ekafleet.agent.caCert.";
        }
        {
          assertion =
            !(cfg.agent.dns.enable && cfg.agent.dns.configureResolver)
            || cfg.agent.dns.listen == "127.0.0.1:53";
          message = "services.ekafleet.agent.dns.configureResolver requires dns.listen = \"127.0.0.1:53\".";
        }
      ];

      networking.nameservers = lib.mkIf (cfg.agent.dns.enable && cfg.agent.dns.configureResolver) (
        lib.mkBefore [ "127.0.0.1" ]
      );

      # Namespace uplinks (host side of each namespace's veth) are routed
      # by the agent; a DHCP client must not configure them.
      networking.dhcpcd.denyInterfaces = [ "nu-*" ];
      networking.networkmanager.unmanaged = [ "interface-name:nu-*" ];

      systemd.services.ekafleet-agent = {
        description = "ekafleet data plane agent";
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        # Fetches and roots service closures; manages the mesh interface.
        path = [
          config.nix.package
          pkgs.iproute2
          pkgs.wireguard-tools
          # Network policy: nft, and nsenter to apply it in namespace networks.
          pkgs.nftables
          pkgs.util-linux
        ];

        serviceConfig =
          let
            caCertArg = lib.optionalString (cfg.agent.caCert != null) "--ca-cert ${cfg.agent.caCert}";
            # A path, not LoadCredential: the file is typically removed once
            # the node has joined, and a missing credential would fail the unit.
            joinTokenArg = lib.optionalString (
              cfg.agent.joinTokenFile != null
            ) "--join-token-file ${lib.escapeShellArg cfg.agent.joinTokenFile}";
            meshArgs =
              if cfg.agent.mesh.enable then
                "--mesh-port ${toString cfg.agent.mesh.port}"
                + lib.optionalString (
                  cfg.agent.mesh.advertiseAddr != null
                ) " --advertise-addr ${lib.escapeShellArg cfg.agent.mesh.advertiseAddr}"
              else
                "--no-mesh";
            dnsArgs =
              if cfg.agent.dns.enable then
                "--dns-listen ${lib.escapeShellArg cfg.agent.dns.listen}"
                + lib.optionalString (
                  cfg.agent.dns.upstream != [ ]
                ) " --dns-upstream ${lib.escapeShellArg (lib.concatStringsSep "," cfg.agent.dns.upstream)}"
              else
                "--no-dns";
          in
          {
            Type = "simple";
            Restart = "on-failure";
            RestartSec = 5;

            ExecStart = "${cfg.agent.package}/bin/ekafleet agent --join ${cfg.agent.serverAddr} --node-name ${lib.escapeShellArg cfg.agent.nodeName} --data-dir ${cfg.agent.dataDir} --host-key-file ${lib.escapeShellArg cfg.agent.hostKeyFile} ${joinTokenArg} ${caCertArg} ${meshArgs} ${dnsArgs}";

            # The agent requires root for systemd unit management,
            # WireGuard, nftables, and systemd-nspawn containers. It also
            # serves the SPIFFE Workload API (world-connectable socket in
            # /run/ekafleet; every call is attested via SO_PEERCRED + cgroup).
            # The proxy, which handles untrusted network traffic, runs
            # unprivileged in its own unit.
            #
            # No mount-namespacing options (PrivateTmp, ProtectHome, ...):
            # the network namespaces the agent creates are nsfs mounts under
            # /run/netns that service units must see, and mounts made in a
            # private mount namespace never reach the host.
            RuntimeDirectory = "ekafleet";
            RuntimeDirectoryMode = "0755";
            RuntimeDirectoryPreserve = "yes";
            # Nix's caches.
            CacheDirectory = "ekafleet-agent";
          };

        environment = {
          RUST_LOG = "info";
          XDG_CACHE_HOME = "/var/cache/ekafleet-agent";
          EKAFLEET_KEEP_GENERATIONS = toString cfg.agent.keepGenerations;
        }
        // lib.optionalAttrs (cfg.agent.keepGenerationsDays != null) {
          EKAFLEET_KEEP_GENERATIONS_DAYS = toString cfg.agent.keepGenerationsDays;
        };
      };

      systemd.services.ekafleet-proxy = {
        description = "ekafleet service mesh proxy (process-isolated)";
        wantedBy = [ "multi-user.target" ];
        after = [ "ekafleet-agent.service" ];
        wants = [ "ekafleet-agent.service" ];

        serviceConfig = {
          Type = "simple";
          Restart = "on-failure";
          RestartSec = 5;

          ExecStart = "${cfg.agent.package}/bin/ekafleet proxy --listen ${cfg.agent.proxyListen} --trust-domain ${cfg.agent.domain} --data-dir ${cfg.agent.dataDir}${
            lib.optionalString (cfg.agent.proxyTlsListen != null) " --tls-listen ${cfg.agent.proxyTlsListen}"
          }";

          # Unprivileged except CAP_NET_BIND_SERVICE for ports < 1024.
          # Handles untrusted network traffic but has no access to
          # root privileges, the fleet key, or systemd units.
          DynamicUser = true;
          # Reads the keys of TLS routes.
          SupplementaryGroups = [ "ekafleet-ingress-tls" ];
          CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
          AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          NoNewPrivileges = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          PrivateDevices = true;
          RestrictNamespaces = true;
          RestrictRealtime = true;
        };

        environment.RUST_LOG = "info";
      };
    })

    # ── Server and agent on one host ─────────────────────────────────
    #
    # The local agent joins over loopback with the fleet CA, and is handed
    # a fresh join token whenever it starts without a valid node SVID.
    (lib.mkIf (cfg.server.enable && cfg.agent.enable) (
      let
        grpcPort = lib.last (lib.splitString ":" cfg.server.grpcListen);
        joinTokenFile = "/run/ekafleet/join-token";
        provisionJoinToken = pkgs.writeShellScript "ekafleet-agent-join-token" ''
          set -eu
          token_file=${joinTokenFile}
          rm -f "$token_file" "$token_file.tmp"
          svid=${cfg.agent.dataDir}/node-svid.pem
          if [ -f "$svid" ] && ${pkgs.openssl}/bin/openssl x509 -checkend 300 -noout -in "$svid" >/dev/null; then
            exit 0
          fi
          EKAFLEET_TOKEN=$(cat "$CREDENTIALS_DIRECTORY/admin-token")
          EKAFLEET_SERVER=127.0.0.1:${grpcPort}
          EKAFLEET_CA_CERT=${cfg.agent.caCert}
          export EKAFLEET_TOKEN EKAFLEET_SERVER EKAFLEET_CA_CERT
          umask 077
          # Bind the token to this host, when it has a host key.
          set --
          if [ -r ${lib.escapeShellArg "${cfg.agent.hostKeyFile}.pub"} ]; then
            set -- --host-key ${lib.escapeShellArg "${cfg.agent.hostKeyFile}.pub"}
          fi
          # The server may still be starting.
          for _ in $(seq 60); do
            if ${cfg.agent.package}/bin/ekafleet token create --type agent \
                --node ${lib.escapeShellArg cfg.agent.nodeName} --ttl 10m "$@" >"$token_file.tmp"; then
              mv "$token_file.tmp" "$token_file"
              exit 0
            fi
            sleep 1
          done
          echo "cannot create a join token for the local agent" >&2
          exit 1
        '';
      in
      {
        services.ekafleet.agent = {
          serverAddr = lib.mkDefault "127.0.0.1:${grpcPort}";
          caCert = lib.mkDefault "/var/lib/ekafleet-ca/ca-cert.pem";
          joinTokenFile = lib.mkDefault joinTokenFile;
          domain = lib.mkDefault cfg.server.domain;
        };

        systemd.services.ekafleet-agent = {
          after = [ "ekafleet-server.service" ];
          wants = [ "ekafleet-server.service" ];
          serviceConfig = {
            LoadCredential = [ "admin-token:${cfg.server.tokenFile}" ];
            ExecStartPre = lib.mkIf (cfg.agent.joinTokenFile == joinTokenFile) provisionJoinToken;
          };
        };
      }
    ))
  ];
}
