
    // --- The session (pack 1.4.7) ---------------------------------------------
    // Before any read: what the session running this script may see. None of
    // it is a recorded read - a role check, the name of the
    // impersonating user (empty when there is none), two counts of
    // sys_properties (every row, and the rows this session is given) and a
    // read-permission check on four tables. Printed in the header as
    // `session`, and as the first output line.
    section('session')
    var sessionStart = new Date().getTime()
    var SESSION_TABLES = ['sys_plugins', 'sysauto_script']
    SESSION_TABLES.push('sys_rate_limit_rules', 'sys_upgrade_history')

    // The rows of a table this session is given: a GlideRecordSecure query,
    // counted row by row (its row count alone ignores the row ACLs)
    function visibleCount(path) {
        try {
            var vr = new GlideRecordSecure(path)
            if (!vr.isValid()) {
                return null
            }
            if (!vr.canRead()) {
                return 0
            }
            vr.query()
            var vn = 0
            while (vr.next()) {
                vn++
            }
            return vn
        } catch (e) {
            return null
        }
    }

    function refusedTables(names) {
        var out = []
        for (var ri = 0; ri < names.length; ri++) {
            try {
                var rr = new GlideRecordSecure(names[ri])
                if (rr.isValid() && !rr.canRead()) {
                    out.push(names[ri])
                }
            } catch (e) {
                // a check that failed is neither a refusal nor a pass:
                // the whole list is not known
                return null
            }
        }
        return out
    }

    function glideSession() {
        var s = { admin: null, scope: null, impersonating: false }
        s.props_visible = null
        s.props_total = null
        s.refused = []
        try {
            s.admin = String(gs.hasRole('admin')) === 'true'
        } catch (e) {
            s.admin = null
        }
        // read once, as the script's first statement
        s.scope = runScope
        // true or false, never null: a name means the session impersonates
        try {
            var imp = gs.getImpersonatingUserName()
            s.impersonating = imp !== null && imp !== undefined
            s.impersonating = s.impersonating && String(imp) !== ''
        } catch (e) {
            s.impersonating = false
        }
        s.props_total = glideCount('sys_properties', '')
        s.props_visible = visibleCount('sys_properties')
        s.refused = refusedTables(SESSION_TABLES)
        return s
    }

    var session = null
    if (hook) {
        session = hook('session', 'session', {})
    }
    if (session === undefined || session === null) {
        session = glideSession()
    }
    // null: a permission check failed, so which tables refuse is not known
    if (!isArray(session.refused)) {
        session.refused = null
    }
    session.impersonating = session.impersonating === true
    // Why the capture is partial, if it is. The two property counts are facts
    // and not a reason: an admin walking every row is given fewer than the
    // instance counts. A fourth reason, named_read_short, is added when a
    // read of properties by name returns fewer rows than its count. The
    // scope is not one: outside global the script stopped at its first line.
    var sessionReasons = []
    if (session.admin !== true) {
        sessionReasons.push('not_admin')
    }
    if (session.impersonating) {
        sessionReasons.push('impersonating')
    }
    if (session.refused !== null && session.refused.length > 0) {
        sessionReasons.push('tables_refused')
    }
    var noticed = false
    function partialNotice() {
        if (noticed) {
            return
        }
        noticed = true
        gs.print('PARTIAL CAPTURE: this session cannot read everything the scan'
            + ' asks for.')
        gs.print('The script goes on, but rows this session is not given are'
            + ' missing from the capture: its results will be incomplete.')
        gs.print('For a complete capture, run it again from an admin session,'
            + ' in the global scope, without impersonation.')
    }
    // A read of properties by name: fewer rows than the instance counts,
    // below the read's own limit, is rows this session was not given.
    var namedShort = false
    function named(ans, limit) {
        if (!ans.error && typeof ans.total === 'number') {
            var got = ans.result.length
            if (got < ans.total && got < limit) {
                namedShort = true
            }
        }
        return ans
    }
    var sessionLine = 'session admin=' + session.admin
    sessionLine += ' scope=' + session.scope
    sessionLine += ' impersonating=' + session.impersonating
    sessionLine += ' properties ' + session.props_visible
    sessionLine += ' of ' + session.props_total + ' refused '
    if (session.refused === null) {
        sessionLine += 'not checked'
    } else {
        sessionLine += session.refused.length ? session.refused.join(',') : 'none'
    }
    gs.print(sessionLine)
    if (sessionReasons.length > 0) {
        partialNotice()
    }
    current.ms += new Date().getTime() - sessionStart

