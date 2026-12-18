# The machines of the cluster. Host names are the keys; `address` is where
# the others reach a server: a DNS name or an IP address.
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
