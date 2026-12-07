# SPDX-License-Identifier: GPL-2.0-only
# Normalize actual strace 7.3 send/receive byte dumps. Do not depend on
# symbolic genl decoding, kernel-assigned family IDs, seq or port IDs.
# The empty-namespace clients send small, synchronous requests. Record
# complete payload bytes, request flags, solicited payloads and terminal
# responses; omit only asynchronous notifications (seq=0) and MSG_PEEK.
function fail(msg) {
    print "client ABI " testcase ": " msg > "/dev/stderr"
    failed=1
    exit 1
}
function hex(s,  n,i,d) {
    n=0
    for(i=1;i<=length(s);i++) {
        d=index("0123456789abcdef",tolower(substr(s,i,1)))-1
        if(d<0) fail("invalid hex")
        n=16*n+d
    }
    return n
}
function u16(p) { return byte[p]+256*byte[p+1] }
function u32(p) { return u16(p)+65536*u16(p+2) }
function signed32(p,  n) { n=u32(p); return n>=2147483648?n-4294967296:n }
function payload(p,n,  s,i) {
    s=""
    for(i=p;i<p+n;i++) s=s sprintf("%02x",byte[i])
    return s
}
function discover(p,n,  a,end,len,kind,name,id) {
    if(n<20 || byte[p+16]!=1) return
    a=p+20;end=p+n;name="";id=0
    while(a+4<=end) {
        len=u16(a);kind=u16(a+2)%16384
        if(len<4 || a+len>end) fail("invalid controller attr")
        if(kind==1 && len==6) id=u16(a+4)
        if(kind==2) name=payload(a+4,len-4)
        a+=4*int((len+3)/4)
    }
    if(a!=end) fail("controller attr alignment")
    if(name=="6e6c383032313100") {
        if(id<=16 || (family && family!=id)) fail("inconsistent nl80211 family ID")
        family=id
    }
}
# Netlink flag meanings depend on the message type. Numeric arithmetic
# keeps the verifier portable to POSIX awk (without implementation-specific
# bitwise operators).
function flag(flags,bit) { return int(flags/bit)%2 }
function dump_request(flags) { return flag(flags,256) && flag(flags,512) }
function message(p,n,  kind,flags,seq,key,ordinal,error,body,dump,capped) {
    kind=u16(p+4);flags=u16(p+6);seq=u32(p+8)
    if(direction=="recv" && kind==16) { discover(p,n);return }
    if(!family) return
    key=socket_key SUBSEP seq
    if(direction=="send" && kind==family) {
        if(n<20 || !seq || !flag(flags,1) || key in request) fail("invalid/duplicate request")
        ordinal=++count;request[key]=ordinal
        request_header[ordinal]=payload(p,16)
        request_flags[ordinal]=flags
        request_payload[ordinal]=payload(p+16,n-16)
        return
    }
    if(direction!="recv") return
    if(kind==family && seq==0) return
    if(!(key in request)) {
        if(kind==family || (kind==2 && n>=36 && u16(p+24)==family))
            fail("uncorrelated nl80211 response")
        return
    }
    ordinal=request[key]
    dump=dump_request(request_flags[ordinal])
    if(kind==family) {
        if(n<20 || terminal[ordinal]!="" || flag(flags,16) ||
            flag(flags,2)!=dump) fail("invalid solicited payload or interrupted dump")
        body=payload(p+16,n-16)
        replies[ordinal]=replies[ordinal] (replies[ordinal]!=""?",":"") body
    } else if(kind==2) {
        if(n<36 || payload(p+20,16)!=request_header[ordinal]) fail("invalid ACK echo")
        if(acked[ordinal]++ || terminal[ordinal]!="") fail("duplicate or late ACK")
        error=signed32(p+16)
        if(error>0) fail("positive netlink error")
        capped=flag(flags,256)
        if(error && !capped) {
            body=request_payload[ordinal]
            if(n<36+length(body)/2 || payload(p+36,length(body)/2)!=body)
                fail("invalid uncapped ACK payload echo")
        }
        # A successful ACK alone is not the terminal record of a dump.
        if(!dump || error) terminal[ordinal]="ack:" error
    } else if(kind==3) {
        if(n<20 || !dump || !flag(flags,2) || flag(flags,16) || terminal[ordinal]!="")
            fail("invalid, duplicate or interrupted dump completion")
        error=signed32(p+16)
        if(error>0) fail("positive dump error")
        terminal[ordinal]="done:" error
    } else {
        fail("unexpected correlated netlink message type " kind)
    }
}
function flush(  p,n) {
    if(direction=="") return
    if(remaining || used!=extent) fail("incomplete syscall byte dump " used "/" extent)
    p=0
    while(p<used) {
        if(used-p<16) fail("short netlink header")
        n=u32(p)
        if(n<16 || p+n>used) fail("invalid netlink extent")
        message(p,n)
        p+=4*int((n+3)/4)
    }
    if(p!=used) fail("netlink alignment")
    delete byte
    direction="";remaining=used=extent=0
}
# A public nl80211 contract, not a byte-for-byte reference transcript.
# These fixtures run in an empty namespace; no wireless object may be
# returned by discovery, and lookup of the loopback interface is ENODEV.
function le16(s,p) { return hex(substr(s,p,2))+256*hex(substr(s,p+2,2)) }
function le32(s,p) { return le16(s,p)+65536*le16(s,p+4) }
function attr32(s,want,  p,n,id,found,value) {
    if(length(s)<8 || length(s)%2) fail("invalid generic-netlink payload")
    p=9
    while(p<=length(s)) {
        if(p+7>length(s)) fail("short attribute header")
        n=le16(s,p);id=le16(s,p+4)%16384
        if(n<4 || p+2*n-1>length(s)) fail("invalid attribute extent")
        if(id==want) {
            if(n!=8 || found++) fail("invalid/duplicate u32 attribute " want)
            value=le32(s,p+8)
        }
        p+=8*int((n+3)/4)
    }
    if(p!=length(s)+1) fail("attribute alignment")
    return found?value:-1
}
function check_contract(i,  cmd,dump,feature,reply,terminal_status,ifindex,wiphy) {
    cmd=hex(substr(request_payload[i],1,2))
    dump=dump_request(request_flags[i])
    reply=replies[i];terminal_status=terminal[i]
    if(cmd==95) { # NL80211_CMD_GET_PROTOCOL_FEATURES
        if(dump || reply=="" || substr(reply,1,2)!="5f" || index(reply,",") ||
            (terminal_status!="" && terminal_status!="ack:0"))
            fail("invalid protocol feature reply")
        feature=attr32(reply,173)
        if(feature<0 || feature%2!=1) fail("split-wiphy support not advertised")
        contract["features"]=1
    } else if(cmd==1 && dump) { # NL80211_CMD_GET_WIPHY
        if(reply!="" || terminal_status!="done:0") fail("empty wiphy dump leaked a record or failed")
        wiphy=attr32(request_payload[i],1)
        if(testcase=="missing-phy" && wiphy!=999) fail("missing PHY selector was not sent")
        contract["phy"]=1
    } else if(cmd==5) { # NL80211_CMD_GET_INTERFACE
        if(dump) {
            if(reply!="" || terminal_status!="done:0") fail("empty interface dump leaked a record or failed")
            contract["dev"]=1
        } else {
            ifindex=attr32(request_payload[i],3)
            if(ifindex!=1 || reply!="" || terminal_status!="ack:-19")
                fail("loopback lookup did not return ENODEV")
            contract["loopback"]=1
        }
    }
}
function require_contract() {
    if((testcase=="empty-phy" || testcase=="missing-phy") &&
        (!contract["features"] || !contract["phy"])) fail("missing wiphy discovery evidence")
    if(testcase=="empty-dev" && !contract["dev"]) fail("missing interface discovery evidence")
    if((testcase=="loopback-info" || testcase=="supplicant" || testcase=="hostapd") &&
        !contract["loopback"]) fail("missing loopback lookup evidence")
    delete contract
}

function finish_trace(  i) {
    flush()
    if(!family || !count) fail("no actual nl80211 traffic")
    for(i=1;i<=count;i++) {
        # Some clients stop at a successful reply without consuming an ACK.
        # Expose that distinction rather than inventing a terminal result.
        if(terminal[i]=="" && (dump_request(request_flags[i]) || replies[i]==""))
            fail("request without complete response")
        check_contract(i)
        printf "%s %d flags=%04x request=%s reply=%s terminal=%s\n", testcase,i,
            request_flags[i],request_payload[i],replies[i],terminal[i]
    }
    require_contract()
    delete sockets;delete request;delete request_flags;delete request_payload
    delete replies;delete terminal;delete acked;delete request_header
    count=family=0
}
$0=="KERNEL LOG BEGIN" {
    if(testcase!="") fail("kernel log interrupts trace")
    kernel_log=1; next
}
$0=="KERNEL LOG END" { kernel_log=0; next }
kernel_log {next}
$1=="TRACE" && $2=="BEGIN" {
    if(testcase!="") fail("nested trace")
    testcase=$3;next
}
$1=="TRACE" && $2=="END" {
    if(testcase!=$3) fail("trace identity")
    finish_trace();testcase="";traces++;next
}
testcase=="" {next}
# Hex rows follow the syscall and its '* N bytes in buffer' record.
$1=="*" && direction!="" {
    if(remaining || $2!~/^[0-9]+$/ || $3!="bytes") fail("invalid byte dump header")
    remaining=$2+0;buffer_offset=0;next
}
$1=="|" && direction!="" {
    if(!remaining || hex($2)!=buffer_offset) fail("invalid byte dump offset")
    n=remaining<16?remaining:16
    for(i=0;i<n;i++) {
        if(length($(i+3))!=2) fail("short hex row")
        byte[used++]=hex($(i+3))
    }
    remaining-=n;buffer_offset+=n;next
}
$1~/^[0-9]+$/ {
    flush()
    if($0~/socket\(AF_NETLINK,/ && $0~/NETLINK_GENERIC\) = [0-9]+$/) {
        sockets[$1 SUBSEP $NF]=++socket_generation;next
    }
    if(match($0,/ (close)\([0-9]+\)/)) {
        fd=substr($0,RSTART,RLENGTH)
        sub(/^.*\(/,"",fd);sub(/\)$/,"",fd)
        if($0~/ = 0$/) delete sockets[$1 SUBSEP fd]
        next
    }
    if(!match($0,/ (sendmsg|sendto|recvmsg|recvfrom)\([0-9]+,/)) next
    call=substr($0,RSTART,RLENGTH)
    fd=call;sub(/^.*\(/,"",fd);sub(/,$/,"",fd)
    fd_key=$1 SUBSEP fd
    if(!(fd_key in sockets) || $0~/MSG_PEEK/ || $NF!~/^[0-9]+$/ || $NF==0) next
    socket_key=sockets[fd_key]
    extent=$NF+0
    direction=call~/ send/?"send":"recv"
    next
}
END {
    if(failed || testcase!="" || direction!="" || traces!=6) exit 1
}
