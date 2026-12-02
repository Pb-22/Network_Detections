@load ../Zeek/main
# Companion consumer checks that detector detachment preserves other readers.
global wdpe_companion: table[string] of count &default=0;
global wdpe_observer_stream: event(f: fa_file, data: string);
global wdpe_terminal_records: count=0;
global wdpe_terminal_evidence: count=0;
event file_new(f: fa_file) &priority=0
    { wdpe_companion[f$id]=0; }
event connection_state_remove(c: connection) &priority=1
    {
    if ( c?$http_state )
        for ( k,h in c$http_state$pending )
            if ( h?$wdpe_context && h$wdpe_context$released )
                {
                ++wdpe_terminal_records;
                wdpe_terminal_evidence+=|h$wdpe_context$raw_uri|+|h$wdpe_context$authority|+|h$wdpe_context$ua|;
                }
    }
event file_over_new_connection(f: fa_file, c: connection, is_orig: bool) &priority=-1
    {
    if ( f$source=="HTTP" && ! is_orig && ! f?$parent_id )
        Files::add_analyzer(f,Files::ANALYZER_DATA_EVENT,[$stream_event=wdpe_observer_stream]);
    }
event wdpe_observer_stream(f: fa_file, data: string)
    { wdpe_companion[f$id]+=|data|; }
event file_state_remove(f: fa_file) &priority=-20
    {
    if ( f$source=="HTTP" && f?$is_orig && ! f$is_orig && ! f?$parent_id )
        {
        print fmt("COMPANION %s %d %d",f$id,wdpe_companion[f$id],f$seen_bytes);
        delete wdpe_companion[f$id];
        }
    }
event zeek_done()
    {
    print fmt("HEALTH %s",to_json(WebDAV_PE::health));
    print fmt("TERMINAL %d %d",wdpe_terminal_records,wdpe_terminal_evidence);
    }
