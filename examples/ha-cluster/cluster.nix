# The machines of the cluster. Host names are the keys; `address` is where
# the others reach a server. It must be an IP address: server certificates
# name the fleet's identities, not host names, so the CLI and the agents
# verify a server reached by IP against its fleet identity only.
{
  domain = "fleet.internal";

  # Three Raft servers tolerate the loss of one. Node ids are unique and
  # never reused.
  servers = {
    server1 = {
      id = 1;
      address = "10.0.0.11";
    };
    server2 = {
      id = 2;
      address = "10.0.0.12";
    };
    server3 = {
      id = 3;
      address = "10.0.0.13";
    };
  };

  # The machines that run services.
  workers = [
    "worker1"
    "worker2"
  ];
}
