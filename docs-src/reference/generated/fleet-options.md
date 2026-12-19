# Fleet Configuration Options

<!-- Generated from nix/lib/fleet-module.nix by `nix run .#update-options-docs`. Do not edit. -->

Every option of the typed fleet configuration (`fleet.*`), as checked
by `ekafleet.lib.evalFleet`. The
[Fleet Configuration](../fleet-config.md) page explains how they fit
together.

## fleet\.admissionWebhooks

Admission webhooks validating deployments\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.admissionWebhooks\.\*\.failPolicy



This option has no description\.



*Type:*
one of “fail”, “ignore”



*Default:*

```nix
"fail"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.admissionWebhooks\.\*\.name



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.admissionWebhooks\.\*\.timeoutSeconds



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.admissionWebhooks\.\*\.url



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts



Threshold alert rules on node and service metrics\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.forSeconds



How long a series must breach before it fires\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
60
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.labels



Extra alert labels, for routing and silences\.



*Type:*
attribute set of string



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.metric



Metric to evaluate\. ` node_* ` metrics are evaluated per node; others
come from service metrics endpoints and are evaluated per instance\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.name



Unique rule name (the ` alertname ` label)\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.node



Only evaluate this node\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.op



This option has no description\.



*Type:*
one of “gt”, “gte”, “lt”, “lte”, “eq”



*Default:*

```nix
"gt"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.service



Only evaluate instances of this service\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.severity



This option has no description\.



*Type:*
one of “info”, “warning”, “critical”



*Default:*

```nix
"warning"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.summary



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.threshold



This option has no description\.



*Type:*
signed integer or floating point number

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.alerts\.\*\.webhookUrl



Alertmanager-compatible webhook receiving firing and resolved alerts\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.domain



SPIFFE trust domain for fleet identities\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.externalServices



Services outside the fleet, resolvable on every node as
` <name>.external.<domain> `\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.externalServices\.\<name>\.addresses



` ip:port ` endpoints (IPv4)\.



*Type:*
non-empty (list of string)



*Example:*

```nix
[
  "10.0.0.50:5432"
]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.externalServices\.\<name>\.healthCheck



Checked from the server\. An address failing two checks in a row is
left out of DNS until a check passes\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.externalServices\.\<name>\.healthCheck\.interval



Seconds between checks\.



*Type:*
positive integer, meaning >0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.externalServices\.\<name>\.healthCheck\.path



HTTP request path (default ` / `)\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.externalServices\.\<name>\.healthCheck\.timeout



Seconds before a check fails\.



*Type:*
positive integer, meaning >0



*Default:*

```nix
2
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.externalServices\.\<name>\.healthCheck\.type



` tcp ` connects; ` http ` sends GET ` path ` and passes on 2xx/3xx\.



*Type:*
one of “tcp”, “http”

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.federation



Trust and service discovery shared with peer clusters\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.federation\.exportServices



Default-namespace services that peers may discover, as
` <svc>.<this fleet's name for the peer>.federation.<domain> ` on their side\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.federation\.peers



Peer clusters, keyed by a local name\. Their services resolve as
` <svc>.<name>.federation.<domain> `, and their trust bundles are
served to workloads\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.federation\.peers\.\<name>\.caCert



PEM of the peer’s root CA certificate (its CA signer’s
` ca-cert.pem `, by default ` /var/lib/ekafleet-ca/ca-cert.pem `)\. The
peer’s servers must chain to it\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.federation\.peers\.\<name>\.endpoint



` host:port ` of the peer server’s federation listener\.



*Type:*
string



*Example:*

```nix
"fleet-east.example.com:7404"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.federation\.peers\.\<name>\.trustDomain



The peer’s SPIFFE trust domain\.



*Type:*
string



*Example:*

```nix
"east.internal"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress



HTTP and TCP routes served by the ingress proxy of selected nodes, keyed by name\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.affinity



Send each client IP to the same replica (and split share) while it serves\.



*Type:*
null or value “clientIp” (singular enum)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.allowedCallers



Accept only clients presenting the X\.509-SVID of one of these services (requires ` tls `)\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.host



Host header to match (without port), or ` * ` for any host\.



*Type:*
string



*Default:*

```nix
"*"
```



*Example:*

```nix
"www.example.com"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.nodes



Serve the route on these nodes\. With neither ` pools ` nor ` nodes `, every node serves it\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.path



Path prefix to match; the longest matching prefix wins\.



*Type:*
string



*Default:*

```nix
"/"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.pools



Serve the route on nodes of these pools\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.port



Name of the service’s port (` services.<svc>.ports.<name> `)\.



*Type:*
string



*Example:*

```nix
"http"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.rateLimit



Limit HTTP requests per client IP; over the limit the proxy answers 429\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.rateLimit\.burst



Requests a client may make at once\.



*Type:*
positive integer, meaning >0

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.rateLimit\.requestsPerSecond



Sustained requests per second per client IP\.



*Type:*
positive integer, meaning >0, or floating point number

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.service



Service receiving the traffic\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.split



Shares of the traffic sent to other services; ` service ` receives the rest\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```



*Example:*

```nix
[
  {
    service = "web-v2";
    weight = 10;
  }
]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.split\.\*\.service



Service declaring the route’s port\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.split\.\*\.weight



Percent of the route’s traffic sent to this service\.



*Type:*
integer between 1 and 100 (both inclusive)

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.tcpPort



Forward TCP connections on this port of the proxy instead of routing HTTP; ` host ` and ` path ` must stay unset\.



*Type:*
null or 16 bit unsigned integer; between 0 and 65535 (both inclusive)



*Default:*

```nix
null
```



*Example:*

```nix
5432
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.tls



Serve the route over HTTPS on the proxy’s TLS listener, choosing the certificate by SNI\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.tls\.certSecret



` _fleet ` secret holding the PEM certificate chain, leaf first\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.ingress\.\<name>\.tls\.keySecret



` _fleet ` secret holding the PEM private key\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines



Statically declared machines, keyed by name\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.capacity



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.capacity\.cpu



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.capacity\.disk



Disk available for volumes, in MB\. Volume ` sizeMb ` counts against
it; 0 means disk is not tracked on this machine\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.capacity\.memory



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.extendedResources



This option has no description\.



*Type:*
attribute set of (unsigned integer, meaning >=0)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.labels



This option has no description\.



*Type:*
attribute set of string



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.pool



This option has no description\.



*Type:*
string



*Default:*

```nix
"default"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.reserved



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.reserved\.cpu



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.reserved\.disk



Disk available for volumes, in MB\. Volume ` sizeMb ` counts against
it; 0 means disk is not tracked on this machine\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.reserved\.memory



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.taints



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.taints\.\*\.effect



This option has no description\.



*Type:*
one of “noSchedule”, “preferNoSchedule”, “noExecute”

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.taints\.\*\.key



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.taints\.\*\.value



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.machines\.\<name>\.targetHost



SSH host used for deployments\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.name



Fleet name\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.namespaces



Namespace settings (quotas), keyed by namespace name\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.namespaces\.\<name>\.quota



Limits on what the namespace’s services may request in total, checked
at apply\. Each service counts at its most instances\. Unset is unlimited\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.namespaces\.\<name>\.quota\.cpu



Total CPU requests, in millicores\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.namespaces\.\<name>\.quota\.disk



Total disk requests, in MB\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.namespaces\.\<name>\.quota\.instances



Total instances\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.namespaces\.\<name>\.quota\.memory



Total memory requests, in MB\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.namespaces\.\<name>\.quota\.services



Number of services\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools



Node pools, keyed by name\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud



This option has no description\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.diskSizeGb



This option has no description\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.drainWaitSeconds



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
30
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.iamInstanceProfile



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image



This option has no description\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.diskImageAttr



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.gcsBucket



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.maxAgeSeconds



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
604800
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.namePrefix



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.nixosConfig



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.retainCount



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
2
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.s3Bucket



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.storageAccount



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.image\.storageContainer



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.imageId



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.instanceType



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.joinTimeoutSeconds



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
600
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.launchTimeoutSeconds



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
300
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.machineCapacity



This option has no description\.



*Type:*
submodule

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.machineCapacity\.cpu



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.machineCapacity\.disk



Disk available for volumes, in MB\. Volume ` sizeMb ` counts against
it; 0 means disk is not tracked on this machine\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.machineCapacity\.memory



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.project



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.provider



This option has no description\.



*Type:*
one of “aws”, “azure”, “gcp”

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.region

This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.resourceGroup



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.securityGroupIds



This option has no description\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.spot



This option has no description\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.spot\.enabled



This option has no description\.



*Type:*
boolean



*Default:*

```nix
false
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.spot\.fallbackToOnDemand



This option has no description\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.spot\.maxPrice



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.sshKeyName



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.subnetId



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.cloud\.zone



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.labels



This option has no description\.



*Type:*
attribute set of string



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.memoryOversubscription



This option has no description\.



*Type:*
boolean



*Default:*

```nix
false
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.scaling



This option has no description\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.scaling\.maxCount



This option has no description\.



*Type:*
unsigned integer, meaning >=0

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.scaling\.minCount



This option has no description\.



*Type:*
unsigned integer, meaning >=0

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.scaling\.rules



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.scaling\.rules\.\*\.metricName



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.scaling\.rules\.\*\.scaleDownThreshold



This option has no description\.



*Type:*
floating point number

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.scaling\.rules\.\*\.scaleUpThreshold



This option has no description\.



*Type:*
floating point number

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.scaling\.rules\.\*\.targetValue



This option has no description\.



*Type:*
floating point number

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.nodePools\.\<name>\.schedulerAlgorithm



This option has no description\.



*Type:*
null or one of “binpack”, “spread”



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.policies



Organizational policy rules evaluated during plan/apply\.



*Type:*
list of attribute set of anything



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.secretEngines



Database engines issuing ` dynamic ` secrets, keyed by name\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.secretEngines\.\<name>\.adminUrlSecret



Fleet secret (` ekafleet secret set _fleet <name> `) holding the admin
connection URL, e\.g\. ` postgres://admin:pw@db:5432/postgres `\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.secretEngines\.\<name>\.database



Database that issued users get access to\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services



Services managed by the fleet, keyed by name\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.command



Command for native (Nix) process services\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.container



OCI container configuration\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.container\.args



Override the image CMD\.



*Type:*
null or (list of string)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.container\.bindMounts



Additional bind mounts (host:container\[:ro])\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.container\.entrypoint



Override the image entrypoint\.



*Type:*
null or (list of string)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.container\.image



OCI image reference\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.container\.pullPolicy



How the server pins the image to a digest at apply time (agents
always run the pinned digest, so a moved tag never changes a running
service; rollbacks run the digest the earlier revision pinned)\.
` Always ` resolves the tag at every apply; ` IfNotPresent ` keeps the
previous revision’s digest while the image reference is unchanged;
` Never ` asks no registry and requires an image pinned with
` @sha256:... `\.



*Type:*
one of “Always”, “IfNotPresent”, “Never”



*Default:*

```nix
"Always"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.container\.registryAuthSecret



Name of a secret holding registry credentials\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.container\.workingDir



Working directory inside the container\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.environment



This option has no description\.



*Type:*
attribute set of string



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.identity



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.identity\.allowedCallers



Services allowed to call this service\. When set, other nodes reach
its ports over the mesh only from nodes running one of them or
serving an ingress route to it (in a namespace: only from the
callers’ replicas)\. Empty leaves it open\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.identity\.allowedTargets



Services this service calls (orders deployments)\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.identity\.egressRules



Outbound traffic this service’s processes may send\. The first
matching rule decides; when any are set, unmatched traffic is
dropped (loopback and replies stay allowed)\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.identity\.egressRules\.\*\.action



Whether matching traffic is sent or dropped\.



*Type:*
one of “allow”, “deny”



*Default:*

```nix
"allow"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.identity\.egressRules\.\*\.destCidr



IPv4 address or CIDR (` 0.0.0.0/0 ` for anywhere)\.



*Type:*
string



*Example:*

```nix
"10.0.0.0/8"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.identity\.egressRules\.\*\.destPorts



TCP and UDP destination ports; empty for all\.



*Type:*
list of 16 bit unsigned integer; between 0 and 65535 (both inclusive)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.lifecycle



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.lifecycle\.postStart



Post-start hook command\.



*Type:*
null or (list of string)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.lifecycle\.preStop



Pre-stop hook command\.



*Type:*
null or (list of string)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.lifecycle\.stopSignal



Signal for graceful shutdown\.



*Type:*
string



*Default:*

```nix
"SIGTERM"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.lifecycle\.terminationGracePeriodSeconds



Seconds to wait before force-killing\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
30
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.metrics



Prometheus endpoint the hosting agent scrapes every 15 seconds on the
service’s loopback (inside its network namespace)\. Series are summed
by metric name per instance; ` up ` reports whether the scrape worked\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.metrics\.path



This option has no description\.



*Type:*
string



*Default:*

```nix
"/metrics"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.metrics\.port



Port of the metrics endpoint on the service’s loopback\.



*Type:*
16 bit unsigned integer; between 0 and 65535 (both inclusive)

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports



This option has no description\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.healthCheck



Unified health check\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.healthCheck\.healthy_threshold



Consecutive successes to be considered healthy\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.healthCheck\.interval



Seconds between probes\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.healthCheck\.path



HTTP path to probe\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.healthCheck\.timeout



Per-probe timeout in seconds\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
5
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.healthCheck\.unhealthy_threshold



Consecutive failures to be considered unhealthy\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.hostname



Virtual hostname for routing\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.liveness



Liveness probe (failures restart the service)\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.liveness\.healthy_threshold



Consecutive successes to be considered healthy\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.liveness\.interval



Seconds between probes\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.liveness\.path



HTTP path to probe\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.liveness\.timeout



Per-probe timeout in seconds\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
5
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.liveness\.unhealthy_threshold



Consecutive failures to be considered unhealthy\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.port



Port number\.



*Type:*
16 bit unsigned integer; between 0 and 65535 (both inclusive)

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.protocol



Protocol (e\.g\. tcp, http)\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.readiness



Readiness probe (failures remove from load balancing)\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.readiness\.healthy_threshold



Consecutive successes to be considered healthy\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.readiness\.interval



Seconds between probes\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.readiness\.path



HTTP path to probe\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.readiness\.timeout



Per-probe timeout in seconds\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
5
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.readiness\.unhealthy_threshold



Consecutive failures to be considered unhealthy\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.startup



Startup probe (suppresses liveness during init)\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.startup\.healthy_threshold



Consecutive successes to be considered healthy\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.startup\.interval



Seconds between probes\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.startup\.path



HTTP path to probe\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.startup\.timeout



Per-probe timeout in seconds\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
5
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.ports\.\<name>\.startup\.unhealthy_threshold



Consecutive failures to be considered unhealthy\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cgroupControls



Explicit systemd cgroup v2 resource controls\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cgroupControls\.cpuWeight



CPU scheduling weight (1-10000)\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
100
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cgroupControls\.ioWeight



IO scheduling weight (1-10000)\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
100
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cgroupControls\.memoryHigh



Soft memory limit in MB\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cgroupControls\.memoryMax



Hard memory limit in MB\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cgroupControls\.oomPolicy



OOM policy\.



*Type:*
one of “stop”, “kill”, “continue”



*Default:*

```nix
"stop"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cgroupControls\.tasksMax



Maximum number of tasks (threads + processes)\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cpu



CPU resources in millicores\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cpu\.limit



Hard limit (drives enforcement)\. null leaves it uncapped\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.cpu\.request



Requested amount (drives scheduling)\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.disk



Disk resources in MB\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.disk\.limit



Hard limit (drives enforcement)\. null leaves it uncapped\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.disk\.request



Requested amount (drives scheduling)\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.extended



Extended/device resources (e\.g\. { gpu = 1; })\.



*Type:*
attribute set of (unsigned integer, meaning >=0)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.memory



Memory resources in MB\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.memory\.limit



Hard limit (drives enforcement)\. null leaves it uncapped\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.resources\.memory\.request



Requested amount (drives scheduling)\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.affinity



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.affinity\.\*\.attribute



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.affinity\.\*\.op

This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.affinity\.\*\.value



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.affinity\.\*\.weight



This option has no description\.



*Type:*
signed integer



*Default:*

```nix
50
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.autoscale



Scale ` replicas ` between ` min ` and ` max ` on metrics (service jobs only)\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.autoscale\.max



This option has no description\.



*Type:*
positive integer, meaning >0

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.autoscale\.min



This option has no description\.



*Type:*
positive integer, meaning >0

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.autoscale\.rules



This option has no description\.



*Type:*
list of (submodule)

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.autoscale\.rules\.\*\.metric



` cpu ` or ` memory ` (utilization of the request), or a metric the
service exports (a per-instance value)\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.autoscale\.rules\.\*\.target



Target utilization (` 0.7 `) or per-instance value\.



*Type:*
positive integer, meaning >0, or floating point number

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.autoscale\.scaleDownDelaySeconds



How long recommendations must stay lower before scaling down\.



*Type:*
positive integer, meaning >0



*Default:*

```nix
300
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.constraints



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.constraints\.\*\.attribute



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.constraints\.\*\.op



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.constraints\.\*\.value



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.disruptionBudget



This option has no description\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.disruptionBudget\.maxUnavailable



This option has no description\.



*Type:*
null or unsigned integer, meaning >=0, or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.disruptionBudget\.minAvailable



This option has no description\.



*Type:*
null or unsigned integer, meaning >=0, or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.migrate



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.migrate\.healthyDeadline



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
300
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.migrate\.maxParallel



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
1
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.migrate\.migrateOnReschedule



This option has no description\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.migrate\.minHealthyTime



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.parameterized



This option has no description\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.parameterized\.optionalParams



This option has no description\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.parameterized\.requiredParams



This option has no description\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.periodic



This option has no description\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.periodic\.concurrencyPolicy



This option has no description\.



*Type:*
one of “allow”, “forbid”, “replace”



*Default:*

```nix
"allow"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.periodic\.cron



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.periodic\.failedJobsHistoryLimit



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
1
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.periodic\.successfulJobsHistoryLimit



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.periodic\.timeZone



This option has no description\.



*Type:*
string



*Default:*

```nix
"UTC"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.pool



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.priority



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
50
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.replicas



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
1
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.reschedule



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.reschedule\.attempts



This option has no description\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.reschedule\.delayFunction



This option has no description\.



*Type:*
one of “constant”, “exponential”, “fibonacci”



*Default:*

```nix
"exponential"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.reschedule\.delaySecs



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
30
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.reschedule\.intervalSecs



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
86400
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.reschedule\.maxDelaySecs



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
3600
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.restart



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.restart\.attempts



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
2
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.restart\.delaySecs



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
15
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.restart\.intervalSecs



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
1800
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.restart\.mode



This option has no description\.



*Type:*
one of “fail”, “delay”



*Default:*

```nix
"fail"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.serviceAffinity



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.serviceAffinity\.\*\.targetService



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.serviceAffinity\.\*\.topologyKey



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.serviceAffinity\.\*\.weight



This option has no description\.



*Type:*
signed integer



*Default:*

```nix
50
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread\.\*\.attribute



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread\.\*\.maxSkew



This option has no description\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread\.\*\.minDomains



This option has no description\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread\.\*\.required



This option has no description\.



*Type:*
boolean



*Default:*

```nix
false
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread\.\*\.targets



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread\.\*\.targets\.\*\.percent



This option has no description\.



*Type:*
unsigned integer, meaning >=0

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread\.\*\.targets\.\*\.value



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.spread\.\*\.weight



This option has no description\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.tolerations



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.tolerations\.\*\.effect



This option has no description\.



*Type:*
null or one of “noSchedule”, “preferNoSchedule”, “noExecute”



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.tolerations\.\*\.key



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.tolerations\.\*\.op



This option has no description\.



*Type:*
one of “equal”, “exists”



*Default:*

```nix
"equal"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.tolerations\.\*\.tolerationSeconds



This option has no description\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.tolerations\.\*\.value



This option has no description\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.type



This option has no description\.



*Type:*
one of “service”, “stateful”, “system”, “batch”, “sysbatch”



*Default:*

```nix
"service"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update



This option has no description\.



*Type:*
submodule



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.autoPromote



This option has no description\.



*Type:*
boolean



*Default:*

```nix
false
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.autoRevert



This option has no description\.



*Type:*
boolean



*Default:*

```nix
false
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.canary



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
0
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.healthCheck



This option has no description\.



*Type:*
one of “checks”, “taskStates”, “manual”



*Default:*

```nix
"checks"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.healthyDeadline



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
300
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.keepBlue



blue-green: seconds blue keeps running after traffic switches to green, ready to switch back\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
300
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.maxParallel



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
1
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.minHealthyTime



This option has no description\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
10
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.progressDeadline



This option has no description\.



*Type:*
null or (unsigned integer, meaning >=0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.scheduling\.update\.strategy



This option has no description\.



*Type:*
one of “rolling”, “canary”, “blue-green”



*Default:*

```nix
"rolling"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.secrets



This option has no description\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.secrets\.\<name>\.engine



Dynamic secrets: the ` secretEngines ` entry issuing them\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.secrets\.\<name>\.role



Dynamic secrets: privileges on the engine’s database\.



*Type:*
null or one of “readonly”, “readwrite”, “admin”



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.secrets\.\<name>\.ttl



Dynamic secrets: lease length in seconds (default 86400, at least
300)\. A new user is issued two thirds of the way through, and the
service restarts to pick it up\.



*Type:*
null or (positive integer, meaning >0)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.secrets\.\<name>\.type



` static `: a value set with ` ekafleet secret set <service> <name> `,
readable by the service at ` /run/secrets/<name> `\. The service starts
once every static secret it declares has a value\. ` dynamic `: database
credentials issued by ` engine `, delivered at the same path as JSON
(` username `, ` password `, ` url `) and replaced before ` ttl ` runs out\.



*Type:*
one of “static”, “dynamic”



*Default:*

```nix
"static"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.sidecars



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.sidecars\.\*\.command



Command to run for this sidecar\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.sidecars\.\*\.environment



Environment variables for the sidecar\.



*Type:*
attribute set of string



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.sidecars\.\*\.name



Sidecar name (unique within the service)\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.templates



This option has no description\.



*Type:*
attribute set of (submodule)



*Default:*

```nix
{ }
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.templates\.\<name>\.changeSignal



Signal to send the service after rendering\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.templates\.\<name>\.destPath



Destination path for the rendered file\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.templates\.\<name>\.perms



Octal file permissions\.



*Type:*
string



*Default:*

```nix
"0644"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.templates\.\<name>\.source



Template source with {{ }} placeholders\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.transitKeys



Transit keys (` ekafleet transit key create `) this service’s workloads
may encrypt and decrypt with, authenticating to the server with their
service SVID\. Each key must be in the service’s namespace\.



*Type:*
list of string



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.volumes



This option has no description\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.volumes\.\*\.accessMode



` ReadWriteOnce `: at most one replica of the service per node (each
node has its own copy)\. ` ReadWriteMany `: replicas on one node share it\.



*Type:*
one of “ReadWriteOnce”, “ReadWriteMany”



*Default:*

```nix
"ReadWriteOnce"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.volumes\.\*\.mountPath



Mount path inside the service\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.volumes\.\*\.name



Volume name (unique within the service)\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.volumes\.\*\.reclaimRetain



Keep the volume’s data on a node the service no longer runs on\.
When false, the data and its snapshots are deleted there\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.volumes\.\*\.sizeMb



Requested size in MB\. Advisory: it is counted against the node’s
disk capacity when scheduling, not enforced on disk\.



*Type:*
unsigned integer, meaning >=0



*Default:*

```nix
1024
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.services\.\<name>\.volumes\.\*\.storageClass



Storage class\. Only ` local ` exists: a directory on the node,
bind-mounted at ` mountPath `, moved along when the service is
rescheduled (stateful services with ` migrate.migrateOnReschedule `)\.



*Type:*
value “local” (singular enum)



*Default:*

```nix
"local"
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy



Cosign signature policy for every container image\. The server verifies
it when pinning image digests at apply, and agents verify it again
before pulling\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy\.enforce



Refuse unsigned images\. When false, failures are only warnings\.



*Type:*
boolean



*Default:*

```nix
true
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy\.keyless

Sigstore keyless verification\. Mutually exclusive with ` publicKeyPem `\.



*Type:*
null or (submodule)



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy\.keyless\.fulcioRootsPem



PEM bundle of trusted Fulcio CA certificates\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy\.keyless\.identities



Accepted signer identities\.



*Type:*
list of (submodule)

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy\.keyless\.identities\.\*\.issuer



OIDC issuer that authenticated the signer, matched exactly\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy\.keyless\.identities\.\*\.subject



Signer SAN identity (email or URI), matched exactly\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy\.keyless\.rekorPublicKeyPem



Rekor transparency-log public key (ECDSA P-256 SPKI PEM)\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.signaturePolicy\.publicKeyPem



Cosign public key (ECDSA P-256 or Ed25519 SPKI PEM)\. Mutually exclusive with ` keyless `\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.webhooks



Webhooks notified of fleet events\.



*Type:*
list of (submodule)



*Default:*

```nix
[ ]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.webhooks\.\*\.events



Event types, ` prefix.* ` patterns or ` * `\.



*Type:*
list of string



*Default:*

```nix
[ ]
```



*Example:*

```nix
[
  "deploy.failed"
  "drain.*"
]
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.webhooks\.\*\.name



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.webhooks\.\*\.secret



Fleet-level static secret (` ekafleet secret set _fleet <name> `) keying
the ` X-Ekafleet-Signature: sha256=<HMAC-SHA256 of the body> ` header\.



*Type:*
null or string



*Default:*

```nix
null
```

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)



## fleet\.webhooks\.\*\.url



This option has no description\.



*Type:*
string

*Declared by:*
 - [nix/lib/fleet-module\.nix](https://github.com/ekala-project/ekafleet/blob/master/nix/lib/fleet-module.nix)


