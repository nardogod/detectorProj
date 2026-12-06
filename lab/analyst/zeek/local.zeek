## Zeek local policy for the Analyst host-only NIC.
## Load with: zeek -i eth1 local.zeek
## (replace eth1 with the host-only interface name)

@load base/protocols/conn
@load base/protocols/http

redef LogAscii::use_json = T;

event zeek_init()
{
    # Prefer writing under the capture directory used by the lab.
    # Operators may override Log::default_logdir via the command line.
}
