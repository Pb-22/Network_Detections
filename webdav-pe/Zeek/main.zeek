@load base/protocols/http
@load base/frameworks/notice
@load ./pe-prefix

module WebDAV_PE;
export {
    redef enum Notice::Type += { Executable_Retrieval };
    const max_active_contexts: count = 128 &redef;
    const context_lifetime: interval = 2min &redef;
    const max_evidence_bytes: count = 4096;
    const max_headers: count = 128;
    type Health: record {
        active_contexts: count &default=0;
        peak_active_contexts: count &default=0;
        retained_prefix_bytes: count &default=0;
        peak_retained_prefix_bytes: count &default=0;
        admission_drops: count &default=0;
        expired_contexts: count &default=0;
        rejected_contexts: count &default=0;
        eligible_files: count &default=0;
        notices: count &default=0;
        raw_uri_contexts: count &default=0;
        peak_raw_uri_contexts: count &default=0;
        raw_uri_bytes: count &default=0;
        peak_raw_uri_bytes: count &default=0;
        raw_uri_drops: count &default=0;
        raw_uri_expirations: count &default=0;
        fast_prefix_rejections: count &default=0;
        admitted_contexts: count &default=0;
        prefix_bytes_copied: count &default=0;
    };
    global health: Health = Health();
}
type Headers: record {
    bad: bool &default=F;
    fields: count &default=0;
    cl_count: count &default=0;

    ce_count: count &default=0;
    ct_count: count &default=0;
    declared: count &default=0;

    files: count &default=0;
    mime_base: count &default=0;
};
type Context: record {
    uid: string;
    id: conn_id;
    depth: count;
    raw_uri: string;
    authority: string;
    ua: string;
    fuid: string &default="";
    h: Headers &default=Headers();
    prefix: string &default="";
    parsed: bool &default=F;
    format: string &default="";
    bad: bool &default=F;
    http_done: bool &default=F;
    file_done: bool &default=F;
    released: bool &default=F;
    http_bytes: count &default=0;
    seen: count &default=0;
    total: count &default=0;
};
# Fixed scalar validation lives on native HTTP records. Do not allocate an
# expiring PE context for ordinary GETs or copy their Host/User-Agent fields.
redef record HTTP::Info += {
    wdpe_context: Context &optional;
    wdpe_request_bad: bool &default=F;
    wdpe_request_client: bool &default=F;
    wdpe_request_fields: count &default=0;
    wdpe_ua_count: count &default=0;
    wdpe_host_count: count &default=0;
    wdpe_raw_expected: bool &default=F;
    wdpe_raw_uri: string &optional;
};
redef record fa_file += { wdpe_context: Context &optional; };
redef record connection += { wdpe_seen: bool &default=F; };
global expire_context: function(t: table[string,count] of Context, uid: string, depth: count): interval;
global expire_raw: function(t: table[string,count] of HTTP::Info, uid: string, depth: count): interval;
global live: table[string,count] of Context &create_expire=context_lifetime &expire_func=expire_context;
# Only escaped targets need an extra raw copy: the native uri is otherwise
# byte-identical to original_URI. This separate cache is bounded and expiring.
global raw_targets: table[string,count] of HTTP::Info &create_expire=context_lifetime &expire_func=expire_raw;
global prefix_data: event(f: fa_file, data: string);
function part(s: string, start: count, length: count): string
    { return sub_bytes(s,start+1,length); }
function impossible_start(data: string, bound: count): bool
    {
    # Negative-only fast path. Every positive still uses the unchanged helper.
    if ( |data|<2 ) return F;
    if ( part(data,0,2)!="MZ" ) return T;
    if ( |data|<64 ) return F;
    local nt=bytestring_to_count(part(data,60,4),T);
    if ( nt<64 || nt+24>PEFileDisguise::max_prefix_bytes || nt+24>bound ) return T;
    return nt+4<=|data| && part(data,nt,4)!="PE\x00\x00";
    }
function stop_prefix(f: fa_file)
    { Files::remove_analyzer(f,Files::ANALYZER_DATA_EVENT,[$stream_event=prefix_data]); }
function release_prefix(x: Context)
    { health$retained_prefix_bytes-=|x$prefix|; x$prefix=""; }
function release_context(x: Context)
    {
    if ( x$released ) return;
    release_prefix(x); x$raw_uri=""; x$authority=""; x$ua="";
    x$released=T; --health$active_contexts;
    if ( [x$uid,x$depth] in live ) delete live[x$uid,x$depth];
    }
function reject_context(x: Context)
    { if ( ! x$released ) ++health$rejected_contexts; x$bad=T; release_context(x); }
function expire_context(t: table[string,count] of Context, uid: string, depth: count): interval
    { local x=t[uid,depth]; ++health$expired_contexts; reject_context(x); return 0secs; }
function release_raw(h: HTTP::Info)
    {
    if ( ! h?$wdpe_raw_uri ) return;
    health$raw_uri_bytes-=|h$wdpe_raw_uri|; --health$raw_uri_contexts;
    delete h$wdpe_raw_uri;
    if ( [h$uid,h$trans_depth] in raw_targets ) delete raw_targets[h$uid,h$trans_depth];
    }
function expire_raw(t: table[string,count] of HTTP::Info, uid: string, depth: count): interval
    {
    local h=t[uid,depth]; h$wdpe_request_bad=T;
    ++health$raw_uri_expirations; release_raw(h); return 0secs;
    }
function finish(x: Context)
    {
    if ( x$released ) return;
    if ( x$bad ) { reject_context(x); return; }
    if ( ! x$http_done || ! x$file_done ) return;
    if ( x$format!="" && x$seen==x$http_bytes &&
         PEFileDisguise::completion_ok(x$http_done,x$file_done,x$bad,x$seen,x$total,x$h$declared) )
        {
        NOTICE([$note=Executable_Retrieval,
            $msg="Complete PE retrieved by a declared Windows WebDAV client",
            $sub=fmt("evidence=same_get_declared_webdav_ua;uid=%s;trans_depth=%d;fuid=%s;method=GET;status=200;uri_hex=%s;authority_hex=%s;user_agent_hex=%s;format=%s;observed_bytes=%d;declared_bytes=%d",
                x$uid,x$depth,x$fuid,bytestring_to_hexstr(x$raw_uri),bytestring_to_hexstr(x$authority),bytestring_to_hexstr(x$ua),x$format=="pe32" ? "PE32" : "PE32+",x$seen,x$h$declared),
            $uid=x$uid,$id=x$id,$fuid=x$fuid,$src=x$id$orig_h,$dst=x$id$resp_h,$p=x$id$resp_p]);
        ++health$notices;
        }
    release_context(x);
    }
function decimal_length(value: string): count
    {
    local v=strip(value);
    if ( |v|>20 || ! ( /^[0-9]+$/ == v ) ) return 0;
    local n: count=0; local i: count=0;
    while ( i<|v| )
        {
        local digit=bytestring_to_count(part(v,i,1))-48; ++i;
        if ( n>(PEFileDisguise::max_object_bytes-digit)/10 ) return 0;
        n=n*10+digit;
        }
    return n;
    }
event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string) &priority=0
    {
    if ( method!="GET" || ! c?$http ) return;
    local h=c$http;
    if ( |original_URI|>max_evidence_bytes ) { h$wdpe_request_bad=T; return; }
    if ( original_URI==unescaped_URI ) return;
    h$wdpe_raw_expected=T;
    if ( health$raw_uri_contexts>=max_active_contexts )
        { ++health$raw_uri_drops; h$wdpe_request_bad=T; return; }
    h$wdpe_raw_uri=original_URI; raw_targets[c$uid,h$trans_depth]=h; c$wdpe_seen=T;
    ++health$raw_uri_contexts; health$raw_uri_bytes+=|original_URI|;
    if ( health$raw_uri_contexts>health$peak_raw_uri_contexts ) health$peak_raw_uri_contexts=health$raw_uri_contexts;
    if ( health$raw_uri_bytes>health$peak_raw_uri_bytes ) health$peak_raw_uri_bytes=health$raw_uri_bytes;
    }
event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
    {
    if ( code>=200 && c?$http && c$http?$wdpe_context )
        c$http$wdpe_context$h=Headers($mime_base=c$http$resp_mime_depth);
    }
event http_header(c: connection, is_orig: bool, name: string, value: string) &priority=0
    {
    if ( ! c?$http ) return;
    if ( is_orig )
        {
        local q=c$http;
        if ( ! q?$method || q$method!="GET" || q$wdpe_request_bad ) return;
        ++q$wdpe_request_fields;
        if ( q$orig_mime_depth!=1 || |value|>max_evidence_bytes || q$wdpe_request_fields>max_headers ) q$wdpe_request_bad=T;
        else if ( name=="USER-AGENT" )
            {
            ++q$wdpe_ua_count;
            q$wdpe_request_client=/^Microsoft-WebDAV-MiniRedir\/[0-9]+(\.[0-9]+)*$/ == strip(value);
            if ( q$wdpe_ua_count>1 || ! q$wdpe_request_client ) q$wdpe_request_bad=T;
            }
        else if ( name=="HOST" ) { ++q$wdpe_host_count; if ( q$wdpe_host_count>1 ) q$wdpe_request_bad=T; }
        else if ( name=="RANGE" ) q$wdpe_request_bad=T;
        if ( q$wdpe_request_bad )
            {
            release_raw(q);
            if ( q?$wdpe_context ) reject_context(q$wdpe_context);
            }
        return;
        }
    if ( ! c$http?$wdpe_context ) return;
    local x=c$http$wdpe_context;
    if ( x$released || ! c$http?$status_code || c$http$status_code<200 ) return;
    local h=x$h; ++h$fields;
    if ( c$http$resp_mime_depth!=h$mime_base+1 || |value|>max_evidence_bytes || h$fields>max_headers ) { h$bad=T; return; }
    if ( name=="CONTENT-LENGTH" )
        { ++h$cl_count; h$declared=decimal_length(value); if ( h$declared==0 || h$cl_count>1 ) h$bad=T; }
    else if ( name=="TRANSFER-ENCODING" || name=="CONTENT-RANGE" ) h$bad=T;
    else if ( name=="CONTENT-ENCODING" )
        { ++h$ce_count; if ( to_lower(strip(value))!="identity" || h$ce_count>1 ) h$bad=T; }
    else if ( name=="CONTENT-TYPE" )
        { ++h$ct_count; if ( /^[ \t]*multipart\// in to_lower(value) || h$ct_count>1 ) h$bad=T; }
    }
event file_over_new_connection(f: fa_file, c: connection, is_orig: bool) &priority=0
    {
    if ( f$source!="HTTP" || ! f?$http || is_orig || ! f?$is_orig || f$is_orig || f?$parent_id || ! f$http?$wdpe_context ) return;
    local x=f$http$wdpe_context; local h=x$h;
    if ( x$released ) return;
    ++h$files;
    if ( h$bad || h$cl_count!=1 || h$files!=1 ||
         ! f$http?$status_code || f$http$status_code!=200 || f$http$range_request ||
         f$http$resp_mime_depth!=h$mime_base+1 || ! f$http?$resp_fuids || |f$http$resp_fuids|!=1 || f$http$resp_fuids[0]!=f$id ||
         c$uid!=x$uid || f$http$trans_depth!=x$depth ) { reject_context(x); return; }
    x$fuid=f$id; f$wdpe_context=x; ++health$eligible_files;
    if ( ! Files::add_analyzer(f,Files::ANALYZER_DATA_EVENT,[$stream_event=prefix_data]) ) reject_context(x);
    }
event prefix_data(f: fa_file, data: string)
    {
    if ( ! f?$wdpe_context ) return;
    local x=f$wdpe_context;
    if ( x$released || x$parsed || x$bad ) { stop_prefix(f); return; }
    local cursor: count=0;
    local bound=x$h$declared;
    if ( |x$prefix|==0 && impossible_start(data,bound) )
        { ++health$fast_prefix_rejections; reject_context(x); stop_prefix(f); return; }
    while ( T )
        {
        local need=PEFileDisguise::header_bytes_needed(x$prefix);
        if ( need>PEFileDisguise::max_prefix_bytes || need>bound ) { reject_context(x); stop_prefix(f); return; }
        if ( |x$prefix|>=need )
            {
            x$format=PEFileDisguise::pe_format(x$prefix,bound); x$parsed=T;
            if ( x$format=="" ) reject_context(x); else release_prefix(x);
            stop_prefix(f); return;
            }
        if ( cursor==|data| ) return;
        local remaining=need-|x$prefix|; local available=|data|-cursor;
        local take=available<remaining ? available : remaining;
        x$prefix=cat(x$prefix,part(data,cursor,take)); cursor+=take;
        health$prefix_bytes_copied+=take;
        health$retained_prefix_bytes+=take;
        if ( health$retained_prefix_bytes>health$peak_retained_prefix_bytes ) health$peak_retained_prefix_bytes=health$retained_prefix_bytes;
        }
    }
event http_content_type(c: connection, is_orig: bool, ty: string, subty: string) &priority=0
    {
    # This event is raised after headers even when Content-Type is absent.
    # Waiting for the whole GET body would miss an earlier complete response.
    if ( ! is_orig || ! c?$http ) return;
    local q=c$http;
    if ( ! q?$method || q$method!="GET" || q?$wdpe_context ) return;
    if ( q$wdpe_request_bad || ! q$wdpe_request_client || q$wdpe_ua_count!=1 || q$wdpe_host_count!=1 ||
         ! q?$host || strip(q$host)=="" || ! q?$user_agent || q$range_request || q$orig_mime_depth!=1 ||
         (q$wdpe_raw_expected && ! q?$wdpe_raw_uri) ) { release_raw(q); return; }
    if ( health$active_contexts>=max_active_contexts ) { ++health$admission_drops; release_raw(q); return; }
    local uri=q?$wdpe_raw_uri ? q$wdpe_raw_uri : q$uri;
    local admitted=Context($uid=c$uid,$id=c$id,$depth=q$trans_depth,$raw_uri=uri,$authority=strip(q$host),$ua=strip(q$user_agent));
    release_raw(q); q$wdpe_context=admitted; c$wdpe_seen=T; live[admitted$uid,admitted$depth]=admitted;
    ++health$active_contexts; ++health$admitted_contexts;
    if ( health$active_contexts>health$peak_active_contexts ) health$peak_active_contexts=health$active_contexts;
    }
event http_message_done(c: connection, is_orig: bool, stat: http_message_stat) &priority=0
    {
    if ( ! c?$http ) return;
    local q=c$http;
    if ( is_orig ) { release_raw(q); return; }
    if ( ! q?$wdpe_context || ! q?$status_code || q$status_code<200 ) return;
    local x=q$wdpe_context;
    if ( x$released ) return;
    x$http_done=T; x$http_bytes=stat$body_length;
    if ( stat$interrupted || stat$content_gap_length!=0 || q$status_code!=200 ||
         q$trans_depth!=x$depth || c$uid!=x$uid || x$h$files!=1 || x$h$bad ||
         stat$body_length!=x$h$declared ) x$bad=T;
    finish(x);
    }
event file_state_remove(f: fa_file) &priority=0
    {
    if ( ! f?$wdpe_context ) return;
    local x=f$wdpe_context;
    x$file_done=T; x$seen=f$seen_bytes;
    if ( f?$total_bytes ) x$total=f$total_bytes; else x$bad=T;
    if ( f$missing_bytes!=0 || f$overflow_bytes!=0 || f$info$timedout || ! x$parsed || f$id!=x$fuid ) x$bad=T;
    finish(x);
    }
event file_gap(f: fa_file, offset: count, len: count)
    { if ( f?$wdpe_context ) reject_context(f$wdpe_context); }
event file_reassembly_overflow(f: fa_file, offset: count, skipped: count)
    { if ( f?$wdpe_context ) reject_context(f$wdpe_context); }
event file_timeout(f: fa_file) &priority=0
    { if ( f?$wdpe_context ) reject_context(f$wdpe_context); }
event connection_state_remove(c: connection) &priority=0
    {
    if ( ! c$wdpe_seen ) return;
    local doomed: vector of Context=vector();
    for ( [u,d] in live ) if ( u==c$uid ) doomed+=live[u,d];
    for ( i in doomed ) reject_context(doomed[i]);
    local raw: vector of HTTP::Info=vector();
    for ( [u2,d2] in raw_targets ) if ( u2==c$uid ) raw+=raw_targets[u2,d2];
    for ( j in raw ) release_raw(raw[j]);
    }
