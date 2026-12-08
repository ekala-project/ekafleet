# Lets a test machine reach the REST API as a verifying client would.
#
# The API is HTTPS by default and presents the server SVID, which is named
# `ekafleet` and chains to the fleet CA: `ekafleet` resolves to the server
# (`serverIp`), and curl trusts the fleet CA (`caCert`, read when curl
# runs). Tests then use `https://ekafleet:7402`.
{
  pkgs,
  serverIp ? "127.0.0.1",
  caCert ? "/var/lib/ekafleet-ca/ca-cert.pem",
}:
{
  networking.hosts.${serverIp} = [ "ekafleet" ];
  systemd.tmpfiles.rules = [
    "L+ /root/.curlrc - - - - ${pkgs.writeText "curlrc" "cacert = ${caCert}\n"}"
  ];
}
