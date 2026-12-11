    // GLOBAL SCOPE ONLY. The first statement: outside the global scope the
    // script stops here, having read nothing. From an application scope the
    // platform records each cross-scope read as a privilege, and that is a
    // write. "rhino.global" is what a Background Script reports in global.
    var runScope = null
    try {
        runScope = gs.getCurrentScopeName()
        runScope = runScope === null || runScope === undefined ? null : String(runScope)
    } catch (e) {
        runScope = null
    }
    if (runScope !== 'global' && runScope !== 'rhino.global') {
        gs.info('nowisor bundle: run this script in the global scope. It ran in'
            + ' scope ' + runScope + ' and stopped. Nothing was read.')
        return
    }
    var BUNDLE_SCHEMA = 2
    // ACL-001's paged reads - every empty ACL and the role rows on them -
    // are the largest reads and may not fit the ~300 s Background Script
    // page on a large instance. OFF by default. To include them, set this
    // to true before you run (R-PACK-1: run OFF first, then ON, and record
    // both timings). OFF: the bundle carries the smaller ACL reads only.
    var READ_EMPTY_ACLS = false
    // PRIV-002's transaction-log reads - for each web-service-only admin, a
    // count of its transactions over 90 days - are the largest single query
    // and may take minutes on an instance with a large transaction log. OFF
    // by default. To include them, set this to true before you run (R-PACK-1:
    // run OFF first, then ON, and record both timings). OFF: each read is
    // recorded as not read, and the check it feeds is not assessed. ON: they
    // are made last, so the time cap stops nothing else.
    var READ_TRANSACTION_LOG = false
    var PACK_VERSION = '1.4.11'
    var TOOL_VERSION = '2.6.1'
    var SEPARATOR = '---NOWISOR_BUNDLE---'
    var END_SEPARATOR = '---NOWISOR_BUNDLE_END---'
    // Schema 2 prints one section per line. A read longer than this goes on
    // over "rows" lines, so no printed line, and no String, holds the bundle.
    var LINE_MAX = 500000
    // One clock for the whole run: no read starts after CAP_MS. A read not
    // started is recorded as not read (its checks are UNKNOWN, never PASS).
    var CAP_MS = 240000
    var NOT_READ = 'NOT_READ_TIME_CAP'
    var NOT_READ_OFF = 'NOT_READ_TRANSACTION_LOG_OFF'
    var DAY_MS = 24 * 60 * 60 * 1000

