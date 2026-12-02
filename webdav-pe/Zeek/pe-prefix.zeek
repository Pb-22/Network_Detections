@load ./pe
module PEFileDisguise;
# Public adapter for the accepted helper's private prefix-sizing function.
export { global header_bytes_needed: function(prefix: string): count; }
function header_bytes_needed(prefix: string): count
    { return needed(prefix); }
