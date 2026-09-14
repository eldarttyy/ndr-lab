##! Zeek site policy for the segmented lab network.
##!
##! Suricata answers "did I see something known-bad." Zeek answers "what is
##! normally here, and what is new." The two are complementary and the overlap
##! is deliberate: community-id in both outputs means one flow can be pulled up
##! in each and compared.

@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/ssl
@load base/protocols/ssh
@load base/protocols/http
@load base/frameworks/notice
@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/known-services
@load policy/protocols/ssl/validate-certs
@load policy/protocols/ssl/log-hostcerts-only
@load policy/frameworks/notice/community-id

# The whole firewall policy as a first-match evaluator, compiled by `make policy`.
@load ./fwpolicy.zeek

redef Site::local_nets = {
    10.20.0.0/16,
};

# One shared flow identifier across Zeek and Suricata.
redef LogAscii::use_json = T;

module Segmentation;

export {
    redef enum Notice::Type += {
        ## A host in the camera segment originated a connection to something
        ## other than the video management server.
        Camera_Egress,
        ## A building-automation controller talked to a host that is not its
        ## supervisor.
        OT_Unexpected_Peer,
        ## A host in a segment was seen offering a service it has never
        ## offered before — the shape of a foothold, not of normal use.
        New_Listening_Service,
    };

    const camera_net = 10.20.10.0/24 &redef;
    const ot_net     = 10.20.50.0/24 &redef;
    const vms_host: set[addr] = { 10.20.40.10 } &redef;
    const ot_supervisor: set[addr] = { 10.20.50.5 } &redef;
}

event connection_established(c: connection)
    {
    local orig = c$id$orig_h;
    local resp = c$id$resp_h;

    if ( orig in camera_net && resp !in vms_host )
        NOTICE([$note=Camera_Egress,
                $conn=c,
                $msg=fmt("camera %s -> %s:%s, outside the permitted VMS path",
                         orig, resp, c$id$resp_p),
                $identifier=cat(orig, resp)]);

    if ( orig in ot_net && resp !in ot_supervisor )
        NOTICE([$note=OT_Unexpected_Peer,
                $conn=c,
                $msg=fmt("BAS controller %s -> %s:%s; expected supervisor only",
                         orig, resp, c$id$resp_p),
                $identifier=cat(orig, resp)]);
    }

# known-services logs a service the first time a host offers it. On a segment of
# appliances that never change, the first time is the whole signal.
event Known::log_known_services(rec: Known::ServicesInfo)
    {
    if ( rec$host in camera_net || rec$host in ot_net )
        NOTICE([$note=New_Listening_Service,
                $src=rec$host,
                $msg=fmt("%s began offering %s/%s on a static-appliance segment",
                         rec$host, rec$port_num, rec$port_proto),
                $identifier=cat(rec$host, rec$port_num)]);
    }
