// Read-only: safe for production use
//
// nowisor bundle tool v2.6.1 - emits nowisor-scan-bundle schema 2
// Paste-into-Background-Script offline mode: no connection, no credentials.
//
// The fifth install-free sensor in tools/. Performs, inside your instance,
// the SAME reads the nowisor advisor makes over the REST Table API when an
// instance is connected, and prints them one section per line - the lines
// you save as nowisor-scan-bundle.json and upload (Instances > Upload
// results). The advisor replays these reads through the code a connected
// scan runs; nothing here scores, correlates or judges.
// Nothing is derived: every read is printed as the Table API would have
// answered it, encoded smaller (rows column by column, a reference as its
// value, a record's package once per read) and decoded exactly by the
// advisor. Two reads the advisor asks for are made narrower or without a
// column nothing uses; the advisor declares both.
//
// TIME: no read starts after 240 s (CAP_MS). A read not reached is recorded
// as not read, and the advisor reports its checks UNKNOWN, never passed.
// Since pack 1.4.6 the transaction-log reads (READ_TRANSACTION_LOG, below)
// are the last section and off as shipped: one took 415 s on an instance.
//
// SESSION (pack 1.4.7): run it from an admin session, in the global scope,
// without impersonation. Before any read the script checks the session it
// runs in and prints one "session" line. Outside the global scope it stops
// at its first line, having read nothing. A capture is partial when the
// session is not an admin's, is impersonating, is refused one of four
// tables, or is given fewer rows than the instance counts on a read of
// properties by name. The script says so in plain words and goes on. Rows
// the session is not given are missing from the capture, so its results
// are incomplete: run it again from an admin session.
// An admin is given fewer property rows than the instance counts when it
// walks them all: that count is recorded as a fact and decides nothing.
// It cannot tell whether "Execute in sandbox?" is ticked: leave it unticked.
//
// WHAT IS IN THE FILE (review it before you send it)
// Configuration property values - except password-type and secret-shaped
// values, which are replaced by "[redacted]" HERE, before anything is printed.
// ACL script and condition text, copied as-is. The users holding admin and
// security_admin (username, full name, last login). Scheduled-job run-as
// accounts. OAuth application names. Knowledge base titles. MID Server
// hostnames. Table and field metadata, plugin and application inventory.
// Since pack 1.4.0, the AI agent surface: agent definitions with their role
// and instruction text (copied as-is, like ACL scripts), tool definitions by
// name, type and target table (no script text), the tools each agent uses
// and the inputs it passes them (secret-shaped parameter values replaced by
// "[redacted]" HERE),
// teams, use cases and their triggers, MCP servers and the tools they expose,
// external agent providers, the user names of AI and machine identities and
// which of them hold admin or security_admin, and a row count of each AI table
// the Table API does not serve.
// Since pack 1.4.2, Security Center (Instance Scan) results: whether Security
// Center is installed and its version, the hardening compliance score, the
// native scans (number, state, type, finding count, duration, date), the
// check inventory (name, active, category, priority, class - never a check's
// code), and for the newest completed scan which check each finding is for
// and whether it is muted, the checks it executed and its category scores.
// It reads what an earlier scan left; it never starts one.
// Since pack 1.4.5, the REST API gate: the four REST_Endpoint ACLs that gate
// the Table, Aggregate, Attachment and Import Set APIs (name, active, last
// update, origin), the role on each, and a count of active users outside the
// global domain where users carry a domain - a count only, no user record.
// Since pack 1.4.7, the session the script ran in: whether it holds admin,
// its scope, whether it is impersonating, how many configuration properties
// it can see of how many exist, and which of four tables refuse it - no user
// data beyond the run-by account. And the name of each ACL operation the
// rules it read refer to by id.
// Since pack 1.4.8, what can grant a role: the create and write ACLs on the
// four role-grant tables (name, operation, decision type, origin, whether
// each has a script or a condition - in these reads,
// never the script or condition text),
// the roles those ACLs name, the user names of the active users who hold
// such a role, the groups that hold admin, which roles contain which, and
// the client-callable script includes and scripted REST operations whose
// script names one of those tables or a longer name that contains it
// (name and origin, and which of them name the table itself - never the
// script).
// Since pack 1.4.9, also the groups that hold security_admin, and - by
// id only - which of those ACLs have a script, and which have a script
// that is exactly a constant false (and which have none). In these four
// reads the script is in the query's condition and is not read out. The
// file as a whole does carry ACL script text (above): the ACL checks read it.
// An id the instance returns goes into a later query only when it is a
// sys_id.
// For those ACLs, script includes and operations, the user name of the
// record's creator, which the origin rule takes as one of its inputs. For
// the ACLs and script includes in the global package, whether that creator
// is a user on this instance: a read of sys_user by those names that
// returns the user name and nothing else.
// No ticket, CMDB or end-user records.
//
// INTEGRITY
// Each printed line's JSON is canonical (keys sorted at every depth, no
// whitespace); `sha256` is the SHA-256 of "<section> <sha256 of the line>\n"
// over every line, in order, and the end line carries it. The advisor
// recomputes it and refuses a file that does not match: edit nothing between
// here and the upload. The hash is printed below and appears on every report as the
// integrity reference; the printed run-by account and instance ID are the
// attribution.
//
// Run it as an admin. Every read is a GlideRecordSecure query (the rows the
// running user may read) or a GlideAggregate count - except the check reads
// added in pack 1.3.9 (the exposure, private-scope, typed dictionary and
// upgrade-history reads), pack 1.3.10 (the origin fields on the ACL,
// script-include, job and dictionary reads, the four counted dynamic-code
// pattern reads, the table-origin read and the knowledge-base reads) and
// pack 1.4.0 (the paged AI-surface reads), pack 1.4.2 (the Security
// Center reads), pack 1.4.5 (the REST API gate reads and the user count)
// and pack 1.4.8 (the routes-to-admin reads),
// which are plain GlideRecord
// queries: an admin's GlideRecordSecure query drops
// rows, so the read comes back short of its total. The 500-row empty-ACL
// summary read also carries origin fields since 1.3.10 but stays a
// GlideRecordSecure query with no total, so the advisor treats it as a floor
// ("at least N"), never the whole set. The mixed state is deliberate until
// the in-instance read plan is redesigned. Nothing is written.
//
// Verified identifiers: the tables and fields are the ones the advisor's
// connected scan reads (published at nowisor.com/access), no others.
//
// ES5-only (Rhino ES0). ASCII-only, short lines, one statement per line.

(function nowisorBundle() {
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

    // --- The one redaction rule (vsme-app lib/secret-property.js) ---------
    // pack 1.4.0 (Gate A): + authorization, private_key, bearer, "API key" on
    // a token boundary
    var SECRET_NAME_SOURCE = '(password|passphrase|secret|token|api[_.]?key|'
        + 'credential)|(?:^|[^a-z0-9])(?:authorization|private[\\s_.-]?key|'
        + 'bearer|api[\\s-]key)(?:[^a-z0-9]|$)'
    var FLAG_OR_NUMBER_SOURCE = '^(true|false|yes|no|-?\\d+)$'
    var REDACTED = '[redacted]'
    var SECRET_NAME = new RegExp(SECRET_NAME_SOURCE, 'i')
    var FLAG_OR_NUMBER = new RegExp(FLAG_OR_NUMBER_SOURCE, 'i')

    function isSecretValue(name, type, value) {
        if (value === undefined || value === null) {
            return false
        }
        var v = String(value)
        if (v === '') {
            return false
        }
        if (FLAG_OR_NUMBER.test(v.replace(/^\s+|\s+$/g, ''))) {
            return false
        }
        if (type !== undefined && type !== null) {
            var tt = String(type).toLowerCase()
            if (tt === 'password' || tt === 'password2') {
                return true
            }
        }
        return SECRET_NAME.test(String(name || ''))
    }

    // An answer's rows, or [] - by an explicit null check: the instance's
    // script engine takes an EMPTY array as false, so `x || []` is never used
    function listOf(v) {
        return v === undefined || v === null ? [] : v
    }

    // WI-AI-2 (pack 1.4.0): the tool parameter columns - an agent's inputs to
    // a tool. Inside the JSON, a scalar under a secret-shaped key, and the
    // value of a name/value pair whose name is secret-shaped, are redacted by
    // the same rule; text that does not parse is redacted whole when it names
    // a secret. Re-serialised only when something was redacted.
    var PARAMETER_JSON_COLUMNS = { sn_aia_agent_tool_m2m: ['inputs'] }

    function isScalar(v) {
        var ty = typeof v
        return ty === 'string' || ty === 'number' || ty === 'boolean'
    }

    function isFlagOrNumber(v) {
        if (!isScalar(v)) {
            return true
        }
        var sv = String(v)
        return sv === '' || FLAG_OR_NUMBER.test(sv.replace(/^\s+|\s+$/g, ''))
    }

    function isArray(v) {
        return Object.prototype.toString.call(v) === '[object Array]'
    }

    function isPasswordType(t) {
        if (t === undefined || t === null) {
            return false
        }
        var tt = String(t).toLowerCase()
        return tt === 'password' || tt === 'password2'
    }

    // A string that is itself a JSON object or array, parsed; else null
    function nestedJson(text) {
        var tx = text.replace(/^\s+|\s+$/g, '')
        var c0 = tx.charAt(0)
        if (c0 !== '{' && c0 !== '[') {
            return null
        }
        try {
            var nv = JSON.parse(tx)
            return nv !== null && typeof nv === 'object' ? nv : null
        } catch (e) {
            return null
        }
    }

    // { node, changed }: every string that names a secret is redacted
    // whole, a string that is itself JSON is redacted inside, and a
    // secret-shaped key or name/value pair redacts its whole value
    function redactParameterNode(node) {
        var r = null
        if (typeof node === 'string') {
            var nested = nestedJson(node)
            if (nested !== null) {
                r = redactParameterNode(nested)
                if (r.changed) {
                    return { node: JSON.stringify(r.node), changed: true }
                }
                return { node: node, changed: false }
            }
            if (!isFlagOrNumber(node) && SECRET_NAME.test(node)) {
                return { node: REDACTED, changed: true }
            }
            return { node: node, changed: false }
        }
        if (isArray(node)) {
            var arr = []
            var achanged = false
            for (var ai = 0; ai < node.length; ai++) {
                r = redactParameterNode(node[ai])
                if (r.changed) {
                    achanged = true
                }
                arr.push(r.node)
            }
            return { node: achanged ? arr : node, changed: achanged }
        }
        if (node === null || typeof node !== 'object') {
            return { node: node, changed: false }
        }
        var out = {}
        var changed = false
        var hasValue = node.hasOwnProperty('value')
        var pair = false
        if (typeof node.name === 'string' && hasValue) {
            pair = SECRET_NAME.test(node.name) || isPasswordType(node.type)
        }
        for (var k in node) {
            if (!node.hasOwnProperty(k)) {
                continue
            }
            var v = node[k]
            var secretSlot = SECRET_NAME.test(k) || (pair && k === 'value')
            if (secretSlot && !isFlagOrNumber(v)) {
                out[k] = REDACTED
                changed = true
            } else if (secretSlot && v !== null && typeof v === 'object') {
                out[k] = REDACTED
                changed = true
            } else if (k === 'name' && typeof v === 'string' && hasValue) {
                out[k] = v
            } else {
                r = redactParameterNode(v)
                out[k] = r.node
                if (r.changed) {
                    changed = true
                }
            }
        }
        return { node: changed ? out : node, changed: changed }
    }

    function redactParameterJson(text) {
        if (typeof text !== 'string' || text === '') {
            return text
        }
        var parsed = null
        try {
            parsed = JSON.parse(text)
        } catch (e) {
            return SECRET_NAME.test(text) ? REDACTED : text
        }
        var pr = redactParameterNode(parsed)
        return pr.changed ? JSON.stringify(pr.node) : text
    }

    function redactRows(path, rows) {
        var cols = PARAMETER_JSON_COLUMNS.hasOwnProperty(path)
            ? PARAMETER_JSON_COLUMNS[path] : null
        if (cols) {
            for (var pi = 0; pi < rows.length; pi++) {
                for (var pc = 0; pc < cols.length; pc++) {
                    if (rows[pi].hasOwnProperty(cols[pc])) {
                        var red = redactParameterJson(rows[pi][cols[pc]])
                        rows[pi][cols[pc]] = red
                    }
                }
            }
            return rows
        }
        if (path !== 'sys_properties') {
            return rows
        }
        for (var i = 0; i < rows.length; i++) {
            var r = rows[i]
            if (r.hasOwnProperty('value')) {
                if (isSecretValue(r.name, r.type, r.value)) {
                    r.value = REDACTED
                }
            }
        }
        return rows
    }

    // --- Instance facts ---------------------------------------------------
    var startMs = new Date().getTime()
    var capturedMs = Math.floor(startMs / 1000) * 1000
    var capturedAt = new Date(capturedMs).toISOString()
    capturedAt = capturedAt.replace(/\.\d{3}Z$/, 'Z')
    var base = String(gs.getProperty('glide.servlet.uri', ''))
    base = base.replace(/\/+$/, '')

    // --- The Table API, answered in-instance --------------------------------
    // A test harness may supply NOWISOR_BUNDLE_READER(kind, path, params) to
    // replace the Glide layer; in an instance it is undefined and unused.
    var hook = null
    if (typeof NOWISOR_BUNDLE_READER === 'function') {
        hook = NOWISOR_BUNDLE_READER
    }

    function fieldList(params) {
        var f = params.sysparm_fields
        if (!f) {
            return []
        }
        return String(f).split(',')
    }

    // A reference field whose dictionary names a reference_key other than
    // sys_id (sys_dictionary.internal_type -> sys_glide_object by name) is
    // linked by the Table API as <table>?<key>=<value>, not <table>/<value>.
    var refKeys = {}

    function referenceKey(path, field) {
        var ck = path + '.' + field
        if (refKeys.hasOwnProperty(ck)) {
            return refKeys[ck]
        }
        var key = ''
        try {
            // The field is defined on this table or an ancestor: walk up
            // sys_db_object.super_class until its dictionary entry is found.
            var t = path
            for (var hop = 0; hop < 20 && t; hop++) {
                var d = new GlideRecord('sys_dictionary')
                d.addQuery('name', t)
                d.addQuery('element', field)
                d.setLimit(1)
                d.query()
                if (d.next()) {
                    key = String(d.getValue('reference_key') || '')
                    break
                }
                var o = new GlideRecord('sys_db_object')
                o.addQuery('name', t)
                o.setLimit(1)
                o.query()
                t = ''
                if (o.next()) {
                    t = String(o.getElement('super_class.name') || '')
                }
            }
        } catch (e) {
            key = ''
        }
        refKeys[ck] = key
        return key
    }

    function elementValue(gr, field) {
        var el = gr.getElement(field)
        if (el === null || el === undefined) {
            return undefined
        }
        if (field.indexOf('.') === -1) {
            if (!gr.isValidField(field)) {
                return undefined
            }
        }
        var raw = el.toString()
        if (raw === null || raw === undefined) {
            raw = ''
        }
        raw = String(raw)
        var ed = el.getED()
        var itype = ed ? String(ed.getInternalType()) : ''
        if (field.indexOf('.') === -1 && itype === 'reference' && raw !== '') {
            var refTable = String(el.getReferenceTable())
            var refKey = referenceKey(String(gr.getTableName()), field)
            var link = base + '/api/now/table/' + refTable + '/' + raw
            if (refKey && refKey !== 'sys_id') {
                link = base + '/api/now/table/' + refTable + '?' + refKey + '=' + raw
            }
            return { link: link, value: raw }
        }
        return raw
    }

    function glideCount(path, query) {
        try {
            var ga = new GlideAggregate(path)
            if (query) {
                ga.addEncodedQuery(query)
            }
            ga.addAggregate('COUNT')
            ga.query()
            if (ga.next()) {
                return parseInt(ga.getAggregate('COUNT'), 10)
            }
            return 0
        } catch (e) {
            return null
        }
    }

    // A count of a plain read is taken once per query, without its ORDERBY.
    var plainCounts = {}

    function plainCount(path, query) {
        var cq = query.replace(/\^?ORDERBY(DESC)?[a-z0-9_.]+/g, '')
        var ck = path + '|' + cq
        if (!plainCounts.hasOwnProperty(ck)) {
            plainCounts[ck] = glideCount(path, cq)
        }
        return plainCounts[ck]
    }

    function glideTable(path, params, wantCount, plain, omit) {
        var gr = null
        if (plain) {
            gr = new GlideRecord(path)
        } else {
            gr = new GlideRecordSecure(path)
        }
        if (!gr.isValid()) {
            return { error: { code: 'SN_API_ERROR:400', message: 'Invalid table ' + path } }
        }
        if (!gr.canRead()) {
            return {
                error: {
                    code: 'INSUFFICIENT_PERMISSIONS',
                    message: 'Insufficient permissions for ' + path
                }
            }
        }
        var query = params.sysparm_query || ''
        if (query) {
            gr.addEncodedQuery(query)
        }
        var limit = parseInt(params.sysparm_limit || '10000', 10)
        var offset = parseInt(params.sysparm_offset || '0', 10)
        if (offset > 0) {
            gr.chooseWindow(offset, offset + limit)
        } else {
            gr.setLimit(limit)
        }
        gr.query()
        var fields = []
        var all = fieldList(params)
        for (var fi = 0; fi < all.length; fi++) {
            if (!omit || omit.indexOf(all[fi]) === -1) {
                fields.push(all[fi])
            }
        }
        var rows = []
        while (gr.next()) {
            var row = {}
            for (var i = 0; i < fields.length; i++) {
                var v = elementValue(gr, fields[i])
                if (v !== undefined) {
                    row[fields[i]] = v
                }
            }
            rows.push(row)
        }
        var total = null
        if (wantCount && plain) {
            total = plainCount(path, query)
        } else if (wantCount) {
            total = glideCount(path, query)
        }
        return { result: rows, total_count: total }
    }

    function glideStats(path) {
        return { count: glideCount(path, '') }
    }

    // --- Recording --------------------------------------------------------
    var reads = []
    // Per-read timing (owner, 2026-10-17: a run killed at 10 min had no way
    // to say where its time went). One entry per read: its index in reads,
    // table, page offset and elapsed ms. No query text, so no user name.
    var timings = []
    // Per-section time (owner R5, 2026-10-19): printed before the reads.
    var sections = []
    var current = null
    var cappedAt = null

    function section(name) {
        current = { section: name, ms: 0, reads: 0 }
        sections.push(current)
    }

    function timed(t0, path, params) {
        var ms = new Date().getTime() - t0
        timings.push({
            i: reads.length - 1,
            path: path,
            offset: String((params || {}).sysparm_offset || '0'),
            ms: ms
        })
        if (current) {
            current.ms += ms
            current.reads += 1
        }
    }

    // True once the run is past CAP_MS; the first read refused names where.
    function overCap() {
        if (new Date().getTime() - startMs < CAP_MS) {
            return false
        }
        if (cappedAt === null) {
            cappedAt = {
                read: reads.length,
                section: current ? current.section : '',
                ms: new Date().getTime() - startMs
            }
        }
        return true
    }

    function notRead() {
        var m = 'not read: the ' + (CAP_MS / 1000) + ' s time cap was reached'
        return { code: NOT_READ, message: m }
    }

    // A read switched off (READ_TRANSACTION_LOG false): recorded, as asked,
    // with the reason it was not made - the bundle carries every read the
    // advisor asks for, and the advisor reports the check UNKNOWN
    function switchedOff(path, params) {
        var t0 = new Date().getTime()
        var p = copy(params)
        var e = { code: NOT_READ_OFF }
        e.message = 'not read: transaction log reads are off'
        reads.push({ kind: 'table', path: path, params: p, error: e })
        timed(t0, path, p)
    }

    function copy(params) {
        var out = {}
        for (var k in params) {
            if (params.hasOwnProperty(k)) {
                out[k] = String(params[k])
            }
        }
        return out
    }

    // Returns { result, total } or { error }. Never throws. `wantCount` asks for
    // the row total (the Table API's X-Total-Count) - only on the reads whose
    // total the advisor uses; a COUNT on every read would scan each table twice.
    // `plain` (pack 1.3.9 check reads only) reads with GlideRecord.
    // `omit` (schema 2): columns the read asks for, as the advisor asks, and
    // does not read - only the ones the advisor declares unused.
    function table(path, params, wantCount, plain, omit) {
        var t0 = new Date().getTime()
        var p = copy(params)
        var ans = null
        try {
            if (overCap()) {
                ans = { error: notRead() }
            } else if (hook) {
                ans = hook('table', path, p)
            } else {
                ans = glideTable(path, p, wantCount, plain, omit)
            }
        } catch (e) {
            ans = { error: { code: 'SN_API_ERROR:500', message: String(e) } }
        }
        if (ans.error) {
            reads.push({ kind: 'table', path: path, params: p, error: ans.error })
            timed(t0, path, p)
            return { error: ans.error }
        }
        var rows = redactRows(path, listOf(ans.result))
        if (omit) {
            for (var oi = 0; oi < rows.length; oi++) {
                for (var oj = 0; oj < omit.length; oj++) {
                    delete rows[oi][omit[oj]]
                }
            }
        }
        var total = null
        if (wantCount && typeof ans.total_count === 'number') {
            total = ans.total_count
        }
        var entry = { kind: 'table', path: path, params: p, result: rows }
        entry.total_count = total
        if (omit) {
            entry.omit = omit
        }
        reads.push(entry)
        timed(t0, path, p)
        return { result: rows, total: total }
    }

    function stats(path) {
        var t0 = new Date().getTime()
        var ans = { count: null }
        if (!overCap()) {
            var sp = { sysparm_count: 'true' }
            ans = hook ? hook('stats', path, sp) : glideStats(path)
        }
        var count = typeof ans.count === 'number' ? ans.count : null
        reads.push({
            kind: 'stats', path: path,
            params: { sysparm_count: 'true' }, count: count
        })
        timed(t0, path, {})
        return count
    }

    function plain(path) {
        // /stats.do cannot be requested from a Background Script; the advisor
        // treats a null answer exactly as a connected scan treats a refusal.
        var text = null
        if (hook) {
            text = hook('plain', path, {}).text
        }
        reads.push({ kind: 'plain', path: path, params: {}, text: text })
        return text
    }

    function isGraceful(err) {
        if (!err) {
            return false
        }
        var c = err.code
        return c === 'INSUFFICIENT_PERMISSIONS' || c === 'SN_API_ERROR:404'
    }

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


    // --- The read plan -----------------------------------------------------------
    // GENERATED from tools/bundle-src/read-plan.json: every read this script
    // makes and records, in order. Edit the JSON and rebuild, never this text.
    var PLAN = {
      plan_schema: 1,
      consts: {
        ORIGIN: 'sys_package,sys_package.name,sys_package.sys_class_name,sys_policy,sys_cre'
            + 'ated_on',
        ADMIN_Q: 'role.name=admin^state=active^user.active=true',
        SECADMIN_Q: 'role.name=security_admin^state=active^user.active=true',
        TARGET_TABLES: [
          'sys_security_acl', 'sys_security_acl_role', 'sys_user', 'sys_user_has_role',
          'sys_user_group', 'sys_user_grmember', 'sys_group_has_role', 'sys_properties',
          'sys_script', 'sys_script_include', 'sys_script_fix', 'sys_script_client',
          'sysauto_script', 'sys_trigger', 'oauth_entity', 'oauth_credential',
          'oauth_entity_profile', 'oauth_entity_scope', 'sys_ws_definition',
          'sys_ws_operation', 'sys_hub_flow', 'sys_processor', 'discovery_credentials',
          'sa_credential', 'sys_plugins', 'v_plugin', 'sys_attachment', 'sys_email',
          'sys_email_account', 'sys_db_object', 'sys_dictionary', 'sys_documentation',
          'sysevent_email_action', 'sysevent_register', 'sys_auth_profile',
          'sys_certificate', 'sys_rest_message', 'sys_rest_message_fn',
          'sso_saml2_configuration', 'sys_impersonation_log'
        ],
        INVENTORY: [
          { table: 'sys_scope', fields: 'name,version,active,scope,sys_id,private,vendor' },
          { table: 'sys_store_app', fields: 'name,version,active,scope,sys_id' }
        ],
        AI_TERMS: 'nameLIKENow Assist^ORnameLIKEGenerative AI^ORnameLIKEAI Agent^ORnameLIKE'
            + 'Control Tower^ORnameLIKEBuild Agent',
        LIKE_PATTERNS: ['eval(', 'new Function(', 'GlideEvaluator', 'GlideScopedEvaluator'],
        AI_READS: [
          {
            table: 'sn_aia_agent',
            fields: 'sys_id,name,internal_name,agent_type,channel,record_type,role,instruct'
                + 'ions,extends,parent,external_agent_configuration,sys_package,sys_package'
                + '.name,sys_package.sys_class_name,sys_policy,sys_created_on'
          },
          {
            table: 'sn_aia_agent_config',
            fields: 'sys_id,agent,active,public,run_as_user,specialist_enabled'
          },
          {
            table: 'sn_aia_tool',
            fields: 'sys_id,name,type,record_type,active,target_document_table,sys_package,'
                + 'sys_package.name,sys_package.sys_class_name,sys_policy,sys_created_on'
          },
          {
            table: 'sn_aia_agent_tool_m2m',
            fields: 'sys_id,agent,tool,active,execution_mode,max_auto_executions,inputs'
          },
          {
            table: 'sn_aia_team',
            fields: 'sys_id,name,sys_package,sys_package.name,sys_package.sys_class_name,sy'
                + 's_policy,sys_created_on'
          },
          { table: 'sn_aia_team_member', fields: 'sys_id,team,agent' },
          {
            table: 'sn_aia_usecase',
            fields: 'sys_id,name,internal_name,execution_mode,team,record_type,sys_package,'
                + 'sys_package.name,sys_package.sys_class_name,sys_policy,sys_created_on'
          },
          {
            table: 'sn_aia_trigger_configuration',
            fields: 'sys_id,usecase,active,run_as_user,channel,enable_discovery,usecase_dis'
                + 'covery,target_table'
          },
          {
            table: 'sn_mcp_server_registry',
            fields: 'sys_id,name,label,source,status,sys_package,sys_package.name,sys_packa'
                + 'ge.sys_class_name,sys_policy,sys_created_on'
          },
          {
            table: 'sn_mcp_tool_definition',
            fields: 'sys_id,name,active,source,category,sys_package,sys_package.name,sys_pa'
                + 'ckage.sys_class_name,sys_policy,sys_created_on'
          },
          {
            table: 'sn_mcp_server_tool_definition_assoc',
            fields: 'sys_id,mcp_server,tool_definition,enabled,visibility'
          },
          { table: 'sn_mcp_server', fields: 'sys_id,name,connection_alias' },
          { table: 'sn_mcp_server_tool', fields: 'sys_id,name,mcp_server' },
          {
            table: 'sn_aia_external_agent_provider',
            fields: 'sys_id,name,is_secondary,version'
          },
          {
            table: 'sn_aia_external_agent_configuration',
            fields: 'sys_id,name,external_agent_provider,synchronous'
          },
          {
            table: 'sn_ai_sp_threat_analysis_config',
            fields: 'sys_id,active,sample_size,analysis_type'
          }
        ],
        AI_IDENTITY_READS: [
          {
            table: 'sys_user', query: 'identity_typeINai_agent,machine',
            fields: 'sys_id,user_name,identity_type,active'
          },
          {
            table: 'sys_user_has_role',
            query: 'user.identity_typeINai_agent,machine^role.nameINadmin,security_admin^st'
                + 'ate=active',
            fields: 'sys_id,user,role.name'
          }
        ],
        AI_COUNT_ONLY: [
          'auth_server_connection_tool_scan_job', 'auth_server_connection_tool_scan_result',
          'mcp_auth_scopes', 'np$sys_generative_ai_model_config',
          'sn_ai_governance_ai_asset_virtual', 'sn_ai_governance_ai_configurations_virtual',
          'sn_ai_governance_asset_metadata_fields',
          'sn_ai_governance_asset_metadata_staging', 'sn_ai_governance_asset_semantic_tag',
          'sn_ai_governance_asset_state_lifecycle_mapping',
          'sn_ai_governance_enrichment_field_strategy_m2m',
          'sn_ai_governance_enrichment_recommendation',
          'sn_ai_governance_enrichment_strategy',
          'sn_ai_governance_enrichment_target_field', 'sn_ai_governance_enrichment_task',
          'sn_ai_governance_m2m_asset_detail_semantic_tag',
          'sn_ai_governance_reconcile_duplicate_task',
          'sn_ai_governance_reconcile_duplicate_task_detail',
          'sn_ai_governance_st_related_variants', 'sn_ai_sp_asset_security_task',
          'sn_awh_mcp_client_integration', 'sn_awh_mcp_otel_gaic_log', 'sn_awh_mcp_policy',
          'sn_awh_mcp_policy_attributes', 'sn_awh_mcp_policy_mapping',
          'sn_awh_mcp_policy_type', 'sn_awh_st_mcp_tools_view',
          'st_awh_mcp_otel_mcp_servers', 'st_awh_mcp_otel_mcp_tools',
          'alm_ai_digital_asset', 'auth_server_connection', 'oauth_entity_scope',
          'sys_agent_access_permission_set_configuration',
          'sys_agent_access_role_configuration', 'sys_agent_access_role_mapping'
        ],
        AI_TABLES: [
          'alm_ai_digital_asset', 'auth_server_connection',
          'auth_server_connection_tool_scan_job', 'auth_server_connection_tool_scan_result',
          'mcp_auth_scopes', 'np$sys_generative_ai_model_config', 'oauth_entity_scope',
          'sn_ai_governance_ai_asset_virtual', 'sn_ai_governance_ai_configurations_virtual',
          'sn_ai_governance_asset_metadata_fields',
          'sn_ai_governance_asset_metadata_staging', 'sn_ai_governance_asset_semantic_tag',
          'sn_ai_governance_asset_state_lifecycle_mapping',
          'sn_ai_governance_enrichment_field_strategy_m2m',
          'sn_ai_governance_enrichment_recommendation',
          'sn_ai_governance_enrichment_strategy',
          'sn_ai_governance_enrichment_target_field', 'sn_ai_governance_enrichment_task',
          'sn_ai_governance_m2m_asset_detail_semantic_tag',
          'sn_ai_governance_reconcile_duplicate_task',
          'sn_ai_governance_reconcile_duplicate_task_detail',
          'sn_ai_governance_st_related_variants', 'sn_ai_sp_asset_security_task',
          'sn_ai_sp_threat_analysis_config', 'sn_aia_agent', 'sn_aia_agent_config',
          'sn_aia_agent_tool_m2m', 'sn_aia_external_agent_configuration',
          'sn_aia_external_agent_provider', 'sn_aia_team', 'sn_aia_team_member',
          'sn_aia_tool', 'sn_aia_trigger_configuration', 'sn_aia_usecase',
          'sn_awh_mcp_client_integration', 'sn_awh_mcp_otel_gaic_log', 'sn_awh_mcp_policy',
          'sn_awh_mcp_policy_attributes', 'sn_awh_mcp_policy_mapping',
          'sn_awh_mcp_policy_type', 'sn_awh_st_mcp_tools_view', 'sn_mcp_server',
          'sn_mcp_server_registry', 'sn_mcp_server_tool',
          'sn_mcp_server_tool_definition_assoc', 'sn_mcp_tool_definition',
          'st_awh_mcp_otel_mcp_servers', 'st_awh_mcp_otel_mcp_tools',
          'sys_agent_access_permission_set_configuration',
          'sys_agent_access_role_configuration', 'sys_agent_access_role_mapping'
        ],
        ISC_FIELDS: [
          {
            table: 'scan_result',
            fields: 'number,state,scan_type,finding_count,execution_time'
          },
          { table: 'scan_check', fields: 'name,active,category,priority' },
          { table: 'scan_finding', fields: 'result,check,muted' },
          { table: 'scan_check_execution', fields: 'result,check' },
          { table: 'scan_score', fields: 'result,category,score' },
          {
            table: 'sn_vsc_hardening_compliance_scores',
            fields: 'harc_score,harc_compliant,harc_collected'
          },
          { table: 'sn_vsc_instance_hardening_settings', fields: 'compliance_status' }
        ],
        ISC_TABLES: [
          'scan_result', 'scan_check', 'scan_finding', 'scan_check_execution', 'scan_score',
          'sn_vsc_hardening_compliance_scores', 'sn_vsc_instance_hardening_settings'
        ],
        ISC_ELEMENTS: [
          'number', 'state', 'scan_type', 'finding_count', 'execution_time', 'name',
          'active', 'category', 'priority', 'result', 'check', 'muted', 'score',
          'harc_score', 'harc_compliant', 'harc_collected', 'compliance_status'
        ],
        ISC_CORE: ['scan_result', 'scan_check', 'scan_finding', 'scan_check_execution'],
        ISC_HARDENING: [
          'sn_vsc_hardening_compliance_scores', 'sn_vsc_instance_hardening_settings'
        ],
        ISC_SCORE: ['scan_score'],
        RT_TARGETS: [
          'sys_user_has_role', 'sys_group_has_role', 'sys_user_grmember',
          'sys_user_role_contains'
        ],
        RT_NAME: 'nameINsys_user_has_role,sys_group_has_role,sys_user_grmember,sys_user_rol'
            + 'e_contains^ORnameSTARTSWITHsys_user_has_role.^ORnameSTARTSWITHsys_group_has_'
            + 'role.^ORnameSTARTSWITHsys_user_grmember.^ORnameSTARTSWITHsys_user_role_conta'
            + 'ins.',
        RT_ORIGIN: 'sys_package,sys_package.name,sys_package.sys_class_name,sys_policy,sys_'
            + 'created_on,sys_created_by'
      },
      values: [
        { name: 'identityIncomplete', fn: 'identityIncomplete', from: ['ident'] },
        { name: 'tablesFound', fn: 'namesSorted', from: ['tableRows'] },
        { name: 'candIds', fn: 'idsSorted', from: ['cand'] },
        { name: 'since90', fn: 'ninetyDaysBefore', from: ['@captured_ms'] },
        { name: 'wsAdmins', fn: 'webServiceOnlyAdmins', from: ['wsa'] },
        { name: 'postureRefused', fn: 'bothRefused', from: ['cand', 'hard'] },
        { name: 'hasAgentTable', fn: 'namesAgentTable', from: ['dbo'] },
        { name: 'typedTables', fn: 'tableNamesSorted', from: ['typed'] },
        { name: 'scriptedIds', fn: 'idsSorted', from: ['scripted'] },
        { name: 'piiReadIds', fn: 'idsSorted', from: ['piiRead'] },
        { name: 'userHasDomain', fn: 'hasActiveAndDomain', from: ['domainRows'] },
        { name: 'aiHave', fn: 'namesAsText', from: ['aiPresence'] },
        { name: 'iscNotAbsent', fn: 'scopeNotAbsent', from: ['iscScope'] },
        {
          name: 'iscHardeningConfirmed', fn: 'columnsConfirmed',
          from: ['iscDict', 'ISC_FIELDS', 'ISC_HARDENING']
        },
        {
          name: 'iscCoreConfirmed', fn: 'columnsConfirmed',
          from: ['iscDict', 'ISC_FIELDS', 'ISC_CORE']
        },
        {
          name: 'iscScoreConfirmed', fn: 'columnsConfirmed',
          from: ['iscDict', 'ISC_FIELDS', 'ISC_SCORE']
        },
        { name: 'iscScanId', fn: 'newestCompleteScan', from: ['iscResults'] },
        { name: 'rtConfirmed', fn: 'tablesAndColumns', from: ['rtTables', 'rtFields'] },
        { name: 'rtAdmin', fn: 'theOneRoleId', from: ['rtAdminRef'] },
        { name: 'rtSecHeldByNobody', fn: 'readAndEmpty', from: ['rtSecRef'] },
        {
          name: 'rtSec', fn: 'roleIdOrFallback',
          from: ['rtSecRef', 'rtFallback', '@counted.sys_security_acl_role']
        },
        { name: 'rtAclFields', fn: 'aclColumns', from: ['rtConfirmed', 'RT_ORIGIN'] },
        { name: 'rtWriteAcls', fn: 'createAndWriteAcls', from: ['rtAcls', 'RT_TARGETS'] },
        { name: 'rtAclIds', fn: 'rowIds', from: ['rtWriteAcls'] },
        { name: 'rtNamedRoles', fn: 'roleIdsNamed', from: ['rtRoleRows'] },
        {
          name: 'rtDeleg', fn: 'delegatingRoles',
          from: ['rtWriteAcls', 'rtRoleRows', 'rtAdmin', 'rtSec', 'RT_TARGETS']
        },
        {
          name: 'rtLive', fn: 'liveTargets',
          from: ['rtAdmin', 'rtGroups', 'rtContains', 'RT_TARGETS']
        },
        { name: 'rtCreators', fn: 'globalCreators', from: ['rtWriteAcls', 'rtIncRows'] }
      ],
      confirmed: 'rtConfirmed',
      aux_tables: {
        session: [
          'sys_properties', 'sys_plugins', 'sysauto_script', 'sys_rate_limit_rules',
          'sys_upgrade_history'
        ],
        row_reader: ['sys_dictionary', 'sys_db_object'],
        document: ['sys_security_operation']
      },
      steps: [
        {
          id: 'reading.identity', section: 'reading', kind: 'table',
          table: 'sys_properties',
          query: 'name=glide.buildtag.last^ORname=glide.buildtag^ORname=instance_id^ORname='
              + 'instance_name',
          fields: 'name,value', limit: 10, count: true, then: ['named'], bind: 'ident',
          via: 'secure'
        },
        {
          id: 'reading.stats_page', section: 'reading', kind: 'plain', table: '/stats.do',
          when: { value: 'identityIncomplete' }
        },
        {
          id: 'reading.tables', section: 'reading', kind: 'table', table: 'sys_db_object',
          each: { over: 'TARGET_TABLES', chunk: 80, as: 'names' }, query: 'nameIN{names}',
          fields: 'name,label,super_class,sys_scope', limit: 500,
          bind: { name: 'tableRows', rule: 'joined' }, count: false, via: 'secure'
        },
        {
          id: 'reading.columns', section: 'reading', kind: 'table', table: 'sys_dictionary',
          each: { over: 'tablesFound', chunk: 40, as: 'names' },
          query: 'nameIN{names}^element!=NULL',
          fields: 'name,element,column_label,internal_type,max_length,mandatory,read_only,r'
              + 'eference',
          limit: 10000, count: false, via: 'secure'
        },
        {
          id: 'reading.properties', section: 'reading', kind: 'table',
          table: 'sys_properties', query: 'type!=password^type!=password2',
          fields: 'name,value,type', limit: 5000,
          page: { rule: 'walk', stop: 'short', max: 10 }, count: false, via: 'secure'
        },
        {
          id: 'reading.inventory', section: 'reading',
          each: { over: 'INVENTORY', as: 'inv' },
          group: [
            {
              id: 'reading.inventory.count', section: 'reading', kind: 'stats',
              table: '{inv.table}'
            },
            {
              id: 'reading.inventory.rows', section: 'reading', kind: 'table',
              table: '{inv.table}', fields: '{inv.fields}', limit: 2000,
              page: { rule: 'walk', stop: 'empty', max: 50 }, count: false, via: 'secure'
            }
          ]
        },
        {
          id: 'reading.plugins', section: 'reading', kind: 'table', table: 'sys_plugins',
          fields: 'sys_id,name,source,active,description,version', limit: 2000, count: true,
          omit: ['description'], via: 'secure'
        },
        {
          id: 'collector.hardening', section: 'collector', kind: 'table',
          table: 'sys_properties',
          query: 'name=glide.script.use.sandbox^ORname=glide.security.use_csrf_token^ORname'
              + '=glide.basicauth.required.scriptedprocessor^ORname=glide.ui.session_timeou'
              + 't^ORname=glide.security.strict_elevate_privilege^ORname=glide.ui.secure_co'
              + 'okies^ORname=glide.security.file.mime_type.validation^ORname=glide.attachm'
              + 'ent.role',
          fields: 'name,value', limit: 50, count: true, then: ['named'], bind: 'hard',
          via: 'secure'
        },
        {
          id: 'collector.secret_named', section: 'collector', kind: 'table',
          table: 'sys_properties', when: { ok: ['hard'] },
          query: 'nameLIKEpassword^ORnameLIKEcredential^ORnameLIKEsecret^ORnameLIKEapi_key',
          fields: 'name', limit: 1, count: true, via: 'secure'
        },
        {
          id: 'collector.acl_summary', section: 'collector', kind: 'table',
          table: 'sys_security_acl', query: 'active=true^conditionISEMPTY^scriptISEMPTY',
          fields: 'sys_id,name,type,operation,{ORIGIN}', limit: 500, omit: ['type'],
          bind: 'cand', count: false, via: 'secure'
        },
        {
          id: 'collector.acl_summary_roles', section: 'collector', kind: 'table',
          table: 'sys_security_acl_role', when: { rows: 'cand' },
          each: { over: 'candIds', chunk: 100, as: 'ids' },
          query: 'sys_security_aclIN{ids}', fields: 'sys_security_acl', limit: 5000,
          count: false, via: 'secure'
        },
        {
          id: 'collector.client_callable', section: 'collector', kind: 'table',
          table: 'sys_script_include', query: 'client_callable=true^active=true',
          fields: 'name,api_name,access', limit: 200, count: false, via: 'secure'
        },
        {
          id: 'collector.business_rules', section: 'collector', kind: 'table',
          table: 'sys_script', query: 'active=true', fields: 'sys_id', limit: 1,
          count: true, via: 'secure'
        },
        {
          id: 'collector.discovery_credentials', section: 'collector', kind: 'table',
          table: 'discovery_credentials', fields: 'name,type,target_type', limit: 100,
          count: false, via: 'secure'
        },
        {
          id: 'collector.hardening_settings', section: 'collector', kind: 'table',
          table: 'sn_vsc_instance_hardening_settings',
          fields: 'harc_name,risk_score,score_impact,compliance_status', limit: 500,
          count: true, via: 'secure'
        },
        {
          id: 'collector.admins', section: 'collector', kind: 'table',
          table: 'sys_user_has_role', query: '{ADMIN_Q}',
          fields: 'user.user_name,user.last_login_time,user.name', limit: 500, count: false,
          via: 'secure'
        },
        {
          id: 'collector.security_admins', section: 'collector', kind: 'table',
          table: 'sys_user_has_role', query: '{SECADMIN_Q}', fields: 'sys_id', limit: 1,
          count: true, via: 'secure'
        },
        {
          id: 'collector.admins_web_service_only', section: 'collector', kind: 'table',
          table: 'sys_user_has_role', query: '{ADMIN_Q}',
          fields: 'user.user_name,user.web_service_access_only', limit: 500, bind: 'wsa',
          count: false, via: 'secure'
        },
        {
          id: 'collector.oauth_entities', section: 'collector', kind: 'table',
          table: 'oauth_entity', query: 'active=true',
          fields: 'name,type,default_grant_type,inbound_grant_type,access_token_lifespan,re'
              + 'fresh_token_lifespan',
          limit: 100, count: false, via: 'secure'
        },
        {
          id: 'collector.governance_admins', section: 'collector', kind: 'table',
          table: 'sys_user_has_role', query: '{ADMIN_Q}',
          fields: 'user.user_name,user.name', limit: 1000, bind: 'igA', count: false,
          via: 'secure'
        },
        {
          id: 'collector.governance_security_admins', section: 'collector', kind: 'table',
          table: 'sys_user_has_role', query: '{SECADMIN_Q}',
          fields: 'user.user_name,user.name,user.last_login_time', limit: 1000, bind: 'igS',
          count: false, via: 'secure'
        },
        {
          id: 'collector.governance_oauth', section: 'collector', kind: 'table',
          table: 'oauth_entity', query: 'active=true',
          fields: 'sys_id,name,type,access_token_lifespan,refresh_token_lifespan',
          limit: 500, bind: 'igO', count: false, via: 'secure'
        },
        {
          id: 'collector.governance_tokens', section: 'collector', kind: 'table',
          table: 'oauth_credential', when: { ok: ['igA', 'igS', 'igO'] },
          query: 'type=access_token^sys_created_on>={since90}', fields: 'peer',
          limit: 10000, count: false, via: 'secure'
        },
        {
          id: 'collector.mid_servers', section: 'collector', kind: 'table',
          table: 'ecc_agent', query: 'status=Up',
          fields: 'name,status,version,host_name,validated', limit: 50, count: false,
          via: 'secure'
        },
        {
          id: 'collector.import_set_tables', section: 'collector', kind: 'table',
          table: 'sys_db_object', query: 'super_class.name=sys_import_set_row',
          fields: 'name,label', limit: 200, count: false, via: 'secure'
        },
        {
          id: 'collector.rest_apis', section: 'collector', kind: 'table',
          table: 'sys_ws_definition', query: 'active=true',
          fields: 'name,api_id,enforced,version,active,sys_scope.name', limit: 1000,
          count: false, via: 'secure'
        },
        {
          id: 'collector.plugins_active', section: 'collector', kind: 'table',
          table: 'sys_plugins', query: 'active=active', fields: 'name,source', limit: 500,
          count: false, via: 'secure'
        },
        {
          id: 'collector.session_properties', section: 'collector', kind: 'table',
          table: 'sys_properties',
          query: 'name=glide.ui.session_timeout^ORname=glide.authenticate.multifactor^ORnam'
              + 'e=glide.authenticate.external^ORname=glide.authenticate.multisso.enabled',
          fields: 'name,value', limit: 10, count: true, then: ['named'], via: 'secure'
        },
        {
          id: 'collector.api_auth_properties', section: 'collector', kind: 'table',
          table: 'sys_properties',
          query: 'name=glide.basicauth.required.api^ORname=glide.basicauth.required.soap^OR'
              + 'name=glide.basicauth.required.scriptedprocessor^ORname=glide.basicauth.req'
              + 'uired.jsonv2^ORname=glide.basicauth.required.csv^ORname=glide.basicauth.re'
              + 'quired.excel^ORname=glide.basicauth.required.importprocessor^ORname=glide.'
              + 'basicauth.required.pdf^ORname=glide.basicauth.required.rss^ORname=glide.ba'
              + 'sicauth.required.schema^ORname=glide.basicauth.required.unl^ORname=glide.b'
              + 'asicauth.required.wsdl^ORname=glide.basicauth.required.xml^ORname=glide.ba'
              + 'sicauth.required.xsd^ORname=glide.basicauth.required.xmloutputprocessor^OR'
              + 'name=glide.basicauth.required.databrokerrestapiprocessor',
          fields: 'name,value', limit: 50, count: true, then: ['named'], via: 'secure'
        },
        {
          id: 'collector.encryption_plugins', section: 'collector', kind: 'table',
          table: 'sys_plugins',
          query: 'sourceINcom.glide.encryption.core,com.snc.db_encryption,com.glide.column_'
              + 'encryption',
          fields: 'sys_id,name,source,active', limit: 20, count: true, bind: 'enc',
          via: 'secure'
        },
        {
          id: 'collector.encrypted_fields', section: 'collector', kind: 'table',
          table: 'sys_dictionary', when: { ok: ['enc'] },
          query: 'internal_type=encrypted_text^ORinternal_type=password2', fields: 'sys_id',
          limit: 1, count: true, via: 'secure'
        },
        {
          id: 'collector.rate_limit_rules', section: 'collector', kind: 'table',
          table: 'sys_rate_limit_rules', query: 'active=true', fields: 'name,sys_id',
          limit: 25, count: true, via: 'secure'
        },
        {
          id: 'collector.user_probe', section: 'collector', kind: 'table',
          table: 'sys_user', when: { value: 'postureRefused' }, fields: 'sys_id', limit: 1,
          count: false, via: 'secure'
        },
        {
          id: 'check_reads.rest_operations', section: 'check_reads', kind: 'table',
          table: 'sys_ws_operation', query: 'active=true^requires_acl_authorization=false',
          fields: 'sys_id,name,http_method,operation_uri,relative_path,requires_acl_authori'
              + 'zation,requires_authentication,enforce_acl,sys_policy,sys_created_on,sys_p'
              + 'ackage,sys_package.name,sys_package.sys_class_name,web_service_definition,'
              + 'web_service_definition.name,web_service_definition.namespace,web_service_d'
              + 'efinition.active',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.rest_operations_private', section: 'check_reads', kind: 'table',
          table: 'sys_ws_operation',
          query: 'active=true^requires_acl_authorization=false^sys_package.ref_sys_scope.pr'
              + 'ivate=true',
          fields: 'sys_id', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.rest_operations_not_private', section: 'check_reads',
          kind: 'table', table: 'sys_ws_operation',
          query: 'active=true^requires_acl_authorization=false^sys_package.ref_sys_scope.pr'
              + 'ivate=false',
          fields: 'sys_id', limit: 1, count: true, via: 'plain'
        },
        {
          id: 'check_reads.reader_app', section: 'check_reads', kind: 'table',
          table: 'sys_db_object', query: 'name=x_nowisor_vsme_health',
          fields: 'name,sys_package', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.upgrade_history', section: 'check_reads', kind: 'table',
          table: 'sys_upgrade_history', query: 'upgrade_startedISNOTEMPTY',
          fields: 'upgrade_started,upgrade_finished', limit: 1000, count: true,
          via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.secret_columns', section: 'check_reads', kind: 'table',
          table: 'sys_dictionary',
          query: 'elementLIKEpassword^ORelementLIKEsecret^ORelementLIKEtoken^ORelementLIKEk'
              + 'ey^ORelementLIKEcredential^ORcolumn_labelLIKEpassword^ORcolumn_labelLIKEse'
              + 'cret^ORcolumn_labelLIKEtoken^internal_typeINstring,string_full_utf8,html,t'
              + 'ranslated_text',
          fields: 'name,element,column_label,internal_type,sys_scope', limit: 1000,
          count: true, via: 'plain', page: { rule: 'check', max: 50 }, bind: 'typed'
        },
        {
          id: 'check_reads.secret_column_tables', section: 'check_reads', kind: 'table',
          table: 'sys_db_object', when: { complete: 'typed' },
          each: { over: 'typedTables', chunk: 100, as: 'names' },
          query: 'nameIN{names}^ORDERBYsys_id', fields: 'name,sys_scope,{ORIGIN}',
          limit: 1000, count: true, via: 'plain',
          bind: { name: 'typedOrigin', rule: 'joined' }
        },
        {
          id: 'check_reads.secret_column_tables_state', section: 'check_reads',
          kind: 'fact', fact: 'dictTableOrigin', from: ['typed', 'typedOrigin']
        },
        {
          id: 'check_reads.injection_patterns', section: 'check_reads', kind: 'table',
          table: 'sys_script_include', each: { over: 'LIKE_PATTERNS', as: 'pattern' },
          query: 'client_callable=true^active=true^scriptLIKE{pattern}',
          fields: 'sys_id,name,api_name,{ORIGIN}', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.scheduled_run_as', section: 'check_reads', kind: 'table',
          table: 'sysauto_script', query: 'run_asISNOTEMPTY',
          fields: 'name,run_as,run_as.user_name,active,{ORIGIN}', limit: 1000, count: true,
          via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.knowledge_bases', section: 'check_reads', kind: 'table',
          table: 'kb_knowledge_base', query: 'active=true', fields: 'sys_id,title,active',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.knowledge_can_read', section: 'check_reads', kind: 'table',
          table: 'kb_uc_can_read_mtom', query: 'kb_knowledge_baseISNOTEMPTY',
          fields: 'kb_knowledge_base,user_criteria', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.user_criteria_roles', section: 'check_reads', kind: 'table',
          table: 'user_criteria', query: 'roleISNOTEMPTY', fields: 'sys_id,role',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.public_role', section: 'check_reads', kind: 'table',
          table: 'sys_user_role', query: 'name=public', fields: 'sys_id,name', limit: 1000,
          count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.knowledge_pages', section: 'check_reads', kind: 'table',
          table: 'sp_page', query: 'idINkb_home,kb_article_view,kb_search',
          fields: 'id,public', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.exposure_properties', section: 'check_reads', kind: 'table',
          table: 'sys_properties',
          query: 'nameINglide.appcreator.company.code,glide.knowman.block_access_with_no_us'
              + 'er_criteria',
          fields: 'name,value', limit: 4, count: true, via: 'secure', then: ['named']
        },
        {
          id: 'check_reads.named_read_short', section: 'check_reads', kind: 'fact',
          fact: 'namedReadShort'
        },
        {
          id: 'check_reads.wildcard_acls', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl', query: 'active=true^nameLIKE*^ORoperation=*',
          fields: 'name,operation,{ORIGIN}', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.scripted_acls', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl', query: 'active=true^scriptISNOTEMPTY',
          fields: 'sys_id,name,operation,script', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }, bind: 'scripted'
        },
        {
          id: 'check_reads.scripted_acl_roles', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl_role', when: { complete: 'scripted' },
          each: { over: 'scriptedIds', chunk: 100, as: 'ids' },
          query: 'sys_security_aclIN{ids}', fields: 'sys_security_acl', limit: 5000,
          count: false, via: 'secure'
        },
        {
          id: 'check_reads.pii_read_acls', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl',
          query: 'active=true^operation=read^nameINsys_user,sn_hr_core_profile^ORnameSTARTS'
              + 'WITHsys_user.^ORnameSTARTSWITHsn_hr_core_profile.',
          fields: 'sys_id,name,operation,condition,script', limit: 1000, count: true,
          via: 'plain', page: { rule: 'check', max: 50 }, bind: 'piiRead'
        },
        {
          id: 'check_reads.pii_read_acl_roles', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl_role', when: { complete: 'piiRead' },
          each: { over: 'piiReadIds', chunk: 100, as: 'ids' },
          query: 'sys_security_aclIN{ids}', fields: 'sys_security_acl', limit: 5000,
          count: false, via: 'secure'
        },
        {
          id: 'check_reads.audited_tables', section: 'check_reads', kind: 'table',
          table: 'sys_dictionary',
          query: 'nameINsys_user,sys_user_has_role,sys_user_grmember,discovery_credentials^'
              + 'element=NULL',
          fields: 'name,audit', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.rest_gate_acls', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl',
          query: 'type.name=REST_Endpoint^operation.name=execute^nameINTable API,Aggregate '
              + 'API,Attachment API,Import Set API',
          fields: 'sys_id,name,active,type.name,operation.name,sys_updated_on,sys_updated_b'
              + 'y,{ORIGIN}',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.rest_gate_roles', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl_role',
          query: 'sys_security_acl.type.name=REST_Endpoint^sys_security_acl.operation.name='
              + 'execute^sys_security_acl.nameINTable API,Aggregate API,Attachment API,Impo'
              + 'rt Set API',
          fields: 'sys_security_acl,sys_security_acl.name,sys_security_acl.type.name,sys_se'
              + 'curity_acl.operation.name,sys_user_role,sys_user_role.name',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.domain_table', section: 'check_reads', kind: 'table',
          table: 'sys_db_object', query: 'name=domain^ORname=sys_user', fields: 'name',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.user_domain_columns', section: 'check_reads', kind: 'table',
          table: 'sys_dictionary', query: 'name=sys_user^elementINactive,sys_domain',
          fields: 'name,element', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }, bind: 'domainRows'
        },
        {
          id: 'check_reads.non_global_users', section: 'check_reads', kind: 'table',
          table: 'sys_user', when: { value: 'userHasDomain' },
          query: 'active=true^sys_domainISNOTEMPTY^sys_domain!=global', fields: 'sys_id',
          limit: 1, count: true, via: 'plain'
        },
        {
          id: 'check_reads.empty_acls', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl', when: { flag: 'READ_EMPTY_ACLS' },
          query: 'active=true^conditionISEMPTY^scriptISEMPTY',
          fields: 'sys_id,name,operation,{ORIGIN}', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'check_reads.empty_acl_roles', section: 'check_reads', kind: 'table',
          table: 'sys_security_acl_role', when: { flag: 'READ_EMPTY_ACLS' },
          query: 'sys_security_acl.active=true^sys_security_acl.conditionISEMPTY^sys_securi'
              + 'ty_acl.scriptISEMPTY',
          fields: 'sys_security_acl', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'probe.ai_tables', section: 'probe', kind: 'table', table: 'sys_db_object',
          query: 'nameINsn_aia_agent,sn_mcp_server,sys_mcp_server', fields: 'name',
          limit: 10, count: true, bind: 'dbo', via: 'secure'
        },
        {
          id: 'probe.store_apps', section: 'probe', kind: 'table', table: 'sys_store_app',
          query: '{AI_TERMS}', fields: 'name,active,version', limit: 50, count: true,
          via: 'secure'
        },
        {
          id: 'probe.scopes', section: 'probe', kind: 'table', table: 'sys_scope',
          query: '{AI_TERMS}', fields: 'name,active', limit: 50, count: true, via: 'secure'
        },
        {
          id: 'probe.plugins', section: 'probe', kind: 'table', table: 'sys_plugins',
          query: '{AI_TERMS}', fields: 'name,active', limit: 50, count: true, via: 'secure'
        },
        {
          id: 'probe.properties', section: 'probe', kind: 'table', table: 'sys_properties',
          query: 'nameLIKEnowassist^ORnameLIKEgenerative_ai^ORnameLIKEsn_aia',
          fields: 'name', limit: 1, count: true, via: 'secure'
        },
        {
          id: 'probe.agents', section: 'probe', kind: 'table', table: 'sn_aia_agent',
          when: { value: 'hasAgentTable' }, fields: 'sys_id', limit: 1, count: true,
          via: 'secure'
        },
        {
          id: 'ai_surface.tables_present', section: 'ai_surface', kind: 'table',
          table: 'sys_db_object', query: 'nameIN{AI_TABLES}', fields: 'name,ws_access',
          limit: 500, count: true, via: 'secure', bind: 'aiPresence'
        },
        {
          id: 'ai_surface.identity_type_column', section: 'ai_surface', kind: 'table',
          table: 'sys_dictionary', query: 'name=sys_user^element=identity_type',
          fields: 'name,element', limit: 1, count: true, via: 'secure', bind: 'aiColumn'
        },
        {
          id: 'ai_surface.rows', section: 'ai_surface', kind: 'table',
          table: '{read.table}', when: { has: ['aiHave', '{read.table}'] },
          each: { over: 'AI_READS', as: 'read' }, fields: '{read.fields}', limit: 1000,
          count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'ai_surface.identities', section: 'ai_surface', kind: 'table',
          table: '{read.table}', when: { rows: 'aiColumn' },
          each: { over: 'AI_IDENTITY_READS', as: 'read' }, query: '{read.query}',
          fields: '{read.fields}', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'ai_surface.agent_properties', section: 'ai_surface', kind: 'table',
          table: 'sys_properties',
          query: 'nameINsn_aia.enable_aiagents_discovery,sn_aia.external_agent_guardian_che'
              + 'ck',
          fields: 'sys_id,name,value', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'ai_surface.open_security_tasks', section: 'ai_surface', kind: 'table',
          table: 'sn_ai_sp_asset_security_task',
          when: { has: ['aiHave', 'sn_ai_sp_asset_security_task'] }, query: 'active=true',
          fields: 'sys_id', limit: 1, count: true, via: 'secure'
        },
        {
          id: 'ai_surface.counts', section: 'ai_surface', kind: 'table', table: '{name}',
          when: { has: ['aiHave', '{name}'] }, each: { over: 'AI_COUNT_ONLY', as: 'name' },
          fields: 'sys_id', limit: 1, count: true, via: 'secure'
        },
        {
          id: 'isc.scope', section: 'isc', kind: 'table', table: 'sys_scope',
          query: 'scope=sn_vsc', fields: 'scope,version,active', limit: 1, count: true,
          via: 'plain', bind: 'iscScope'
        },
        {
          id: 'isc.tables', section: 'isc', kind: 'table', table: 'sys_db_object',
          when: { value: 'iscNotAbsent' }, query: 'nameIN{ISC_TABLES}',
          fields: 'name,ws_access', limit: 14, count: true, via: 'plain'
        },
        {
          id: 'isc.columns', section: 'isc', kind: 'table', table: 'sys_dictionary',
          when: { value: 'iscNotAbsent' },
          query: 'nameIN{ISC_TABLES}^elementIN{ISC_ELEMENTS}', fields: 'name,element',
          limit: 119, count: true, via: 'plain', bind: 'iscDict'
        },
        {
          id: 'isc.hardening_score', section: 'isc', kind: 'table',
          table: 'sn_vsc_hardening_compliance_scores',
          when: { value: 'iscHardeningConfirmed' }, query: 'ORDERBYDESCharc_collected',
          fields: 'harc_score,harc_compliant,harc_collected', limit: 1, count: true,
          via: 'plain'
        },
        {
          id: 'isc.scans', section: 'isc', kind: 'table', table: 'scan_result',
          when: { value: 'iscCoreConfirmed' }, query: 'ORDERBYDESCsys_created_on',
          fields: 'sys_id,number,state,scan_type,finding_count,execution_time,sys_created_o'
              + 'n',
          limit: 100, count: true, via: 'plain', bind: 'iscResults'
        },
        {
          id: 'isc.checks', section: 'isc', kind: 'table', table: 'scan_check',
          when: { value: 'iscCoreConfirmed' }, query: 'ORDERBYsys_id',
          fields: 'sys_id,name,active,category,priority,sys_class_name', limit: 1000,
          count: true, via: 'plain', page: { rule: 'total', max: 10 }
        },
        {
          id: 'isc.findings', section: 'isc', kind: 'table', table: 'scan_finding',
          when: { value: 'iscScanId' }, query: 'result={iscScanId}^ORDERBYsys_id',
          fields: 'check,muted', limit: 1000, count: true, via: 'plain',
          page: { rule: 'total', max: 20 }
        },
        {
          id: 'isc.check_executions', section: 'isc', kind: 'table',
          table: 'scan_check_execution', when: { value: 'iscScanId' },
          query: 'result={iscScanId}^ORDERBYsys_id', fields: 'check', limit: 1000,
          count: true, via: 'plain'
        },
        {
          id: 'isc.scores', section: 'isc', kind: 'table', table: 'scan_score',
          when: { all: [{ value: 'iscScanId' }, { value: 'iscScoreConfirmed' }] },
          query: 'result={iscScanId}^ORDERBYcategory', fields: 'category,score', limit: 100,
          count: true, via: 'plain'
        },
        {
          id: 'routes_to_admin.tables', section: 'routes_to_admin', kind: 'table',
          table: 'sys_db_object',
          query: 'name=sys_user_has_role^ORname=sys_group_has_role^ORname=sys_user_grmember'
              + '^ORname=sys_user_role_contains^ORname=sys_user_role^ORname=sys_user^ORname'
              + '=sys_security_acl^ORname=sys_security_acl_role^ORname=sys_script_include^O'
              + 'Rname=sys_ws_operation',
          fields: 'name', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }, bind: 'rtTables'
        },
        {
          id: 'routes_to_admin.columns', section: 'routes_to_admin', kind: 'table',
          table: 'sys_dictionary',
          query: 'nameINsys_user_has_role,sys_user_role,sys_user,sys_security_acl,sys_secur'
              + 'ity_acl_role,sys_group_has_role,sys_user_role_contains,sys_script_include,'
              + 'sys_ws_operation^elementINactive,advanced,client_callable,condition,contai'
              + 'ns,decision_type,group,name,operation,operation_script,requires_acl_author'
              + 'ization,role,script,security_attribute,state,sys_security_acl,sys_user_rol'
              + 'e,user,user_name',
          fields: 'name,element', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }, bind: 'rtFields'
        },
        {
          id: 'routes_to_admin.admin_role', section: 'routes_to_admin', kind: 'table',
          table: 'sys_user_has_role',
          when: {
            needs: [
              'sys_user_has_role.role', 'sys_user_has_role.state', 'sys_user_role.name'
            ]
          },
          query: 'role.name=admin^state=active', fields: 'role', limit: 1000, count: true,
          via: 'plain', page: { rule: 'check', max: 50 }, bind: 'rtAdminRef'
        },
        {
          id: 'routes_to_admin.security_admin_role', section: 'routes_to_admin',
          kind: 'table', table: 'sys_user_has_role',
          when: {
            needs: [
              'sys_user_has_role.role', 'sys_user_has_role.state', 'sys_user_role.name'
            ]
          },
          query: 'role.name=security_admin^state=active', fields: 'role', limit: 1000,
          count: true, via: 'plain', page: { rule: 'check', max: 50 }, bind: 'rtSecRef'
        },
        {
          id: 'routes_to_admin.acl_roles_count', section: 'routes_to_admin', kind: 'table',
          table: 'sys_security_acl_role',
          when: {
            all: [
              { value: 'rtSecHeldByNobody' },
              { needs: ['sys_security_acl_role.sys_user_role', 'sys_user_role.name'] },
              { uncounted: true }
            ]
          },
          fields: 'sys_id', limit: 1, count: true, via: 'plain', then: ['counts']
        },
        {
          id: 'routes_to_admin.security_admin_role_fallback', section: 'routes_to_admin',
          kind: 'table', table: 'sys_security_acl_role',
          when: {
            all: [
              { value: 'rtSecHeldByNobody' },
              { needs: ['sys_security_acl_role.sys_user_role', 'sys_user_role.name'] }
            ]
          },
          query: 'sys_user_role.name=security_admin', fields: 'sys_user_role', limit: 1,
          count: true, via: 'plain', bind: 'rtFallback'
        },
        {
          id: 'routes_to_admin.acls', section: 'routes_to_admin', kind: 'table',
          table: 'sys_security_acl',
          when: {
            needs: [
              'sys_security_acl.active', 'sys_security_acl.name',
              'sys_security_acl.operation'
            ]
          },
          query: 'active=true^{RT_NAME}', fields: '{rtAclFields}', limit: 1000, count: true,
          via: 'plain', page: { rule: 'check', max: 50 }, bind: 'rtAcls'
        },
        {
          id: 'routes_to_admin.acls_with_condition', section: 'routes_to_admin',
          kind: 'table', table: 'sys_security_acl',
          when: {
            needs: [
              'sys_security_acl.active', 'sys_security_acl.name',
              'sys_security_acl.condition'
            ]
          },
          query: 'active=true^{RT_NAME}^conditionISNOTEMPTY', fields: 'sys_id', limit: 1000,
          count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.acls_script_denies', section: 'routes_to_admin',
          kind: 'table', table: 'sys_security_acl',
          when: {
            needs: [
              'sys_security_acl.active', 'sys_security_acl.name',
              'sys_security_acl.advanced', 'sys_security_acl.script'
            ]
          },
          query: 'active=true^{RT_NAME}^advanced=true^scriptINanswer = false;,answer=false;'
              + ',answer = false,answer=false',
          fields: 'sys_id', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.acls_script_set', section: 'routes_to_admin', kind: 'table',
          table: 'sys_security_acl',
          when: {
            needs: [
              'sys_security_acl.active', 'sys_security_acl.name',
              'sys_security_acl.advanced', 'sys_security_acl.script'
            ]
          },
          query: 'active=true^{RT_NAME}^advanced=true^scriptISNOTEMPTY', fields: 'sys_id',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.acls_script_empty', section: 'routes_to_admin',
          kind: 'table', table: 'sys_security_acl',
          when: {
            needs: [
              'sys_security_acl.active', 'sys_security_acl.name',
              'sys_security_acl.advanced', 'sys_security_acl.script'
            ]
          },
          query: 'active=true^{RT_NAME}^advanced=true^scriptISEMPTY', fields: 'sys_id',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.acls_control', section: 'routes_to_admin', kind: 'table',
          table: 'sys_security_acl',
          when: {
            needs: [
              'sys_security_acl.active', 'sys_security_acl.name', 'sys_security_acl.script'
            ]
          },
          query: 'active=true^{RT_NAME}^scriptINnowisor-control-9f4c2e7a1b6d4083a5e2c7f09b3'
              + 'd6e18',
          fields: 'sys_id', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.role_containment', section: 'routes_to_admin', kind: 'table',
          table: 'sys_user_role_contains',
          when: {
            needs: ['sys_user_role_contains.role', 'sys_user_role_contains.contains']
          },
          fields: 'role,contains', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }, then: ['shortIsNull'], bind: 'rtContains'
        },
        {
          id: 'routes_to_admin.acl_roles', section: 'routes_to_admin', kind: 'table',
          table: 'sys_security_acl_role',
          when: {
            all: [
              { value: 'rtAclIds' },
              {
                needs: [
                  'sys_security_acl_role.sys_security_acl',
                  'sys_security_acl_role.sys_user_role'
                ]
              }
            ]
          },
          each: { over: 'rtAclIds', chunk: 100, as: 'ids' },
          query: 'sys_security_aclIN{ids}', fields: 'sys_security_acl,sys_user_role',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 },
          bind: { name: 'rtRoleRows', rule: 'all' }
        },
        {
          id: 'routes_to_admin.role_names', section: 'routes_to_admin', kind: 'table',
          table: 'sys_user_role',
          when: { all: [{ value: 'rtNamedRoles' }, { needs: ['sys_user_role.name'] }] },
          each: { over: 'rtNamedRoles', chunk: 100, as: 'ids' }, query: 'sys_idIN{ids}',
          fields: 'sys_id,name', limit: 1000, count: true, via: 'plain',
          page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.admin_holders', section: 'routes_to_admin', kind: 'table',
          table: 'sys_user_has_role',
          when: {
            all: [
              { value: 'rtAdmin' },
              {
                needs: [
                  'sys_user_has_role.role', 'sys_user_has_role.state',
                  'sys_user_has_role.user', 'sys_user.active'
                ]
              }
            ]
          },
          query: 'role={rtAdmin}^state=active^user.active=true', fields: 'user,role',
          limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.delegate_holders', section: 'routes_to_admin', kind: 'table',
          table: 'sys_user_has_role',
          when: {
            all: [
              { value: 'rtDeleg' },
              {
                needs: [
                  'sys_user_has_role.role', 'sys_user_has_role.state',
                  'sys_user_has_role.user', 'sys_user.active'
                ]
              }
            ]
          },
          each: { over: 'rtDeleg', chunk: 100, as: 'ids' },
          query: 'roleIN{ids}^state=active^user.active=true',
          fields: 'user,user.user_name,role,inherited', limit: 1000, count: true,
          via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.admin_groups', section: 'routes_to_admin', kind: 'table',
          table: 'sys_group_has_role',
          when: { all: [{ value: 'rtAdmin' }, { needs: ['sys_group_has_role.role'] }] },
          query: 'role={rtAdmin}', fields: 'group,role', limit: 1000, count: true,
          via: 'plain', page: { rule: 'check', max: 50 }, then: ['shortIsNull'],
          bind: 'rtGroups'
        },
        {
          id: 'routes_to_admin.security_admin_groups', section: 'routes_to_admin',
          kind: 'table', table: 'sys_group_has_role',
          when: { all: [{ value: 'rtSec' }, { needs: ['sys_group_has_role.role'] }] },
          query: 'role={rtSec}', fields: 'group,role', limit: 1000, count: true,
          via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'routes_to_admin.writers', section: 'routes_to_admin',
          each: { over: 'rtLive', as: 'target' },
          group: [
            {
              id: 'routes_to_admin.writers.script_includes', section: 'routes_to_admin',
              kind: 'table', table: 'sys_script_include',
              when: {
                needs: [
                  'sys_script_include.client_callable', 'sys_script_include.active',
                  'sys_script_include.script'
                ]
              },
              query: 'client_callable=true^active=true^scriptLIKE{target}',
              fields: 'sys_id,name,api_name,{RT_ORIGIN}', limit: 1000, count: true,
              via: 'plain', page: { rule: 'check', max: 50 },
              bind: { name: 'rtIncRows', rule: 'joined' }
            },
            {
              id: 'routes_to_admin.writers.script_includes_quoted',
              section: 'routes_to_admin', kind: 'table', table: 'sys_script_include',
              when: {
                needs: [
                  'sys_script_include.client_callable', 'sys_script_include.active',
                  'sys_script_include.script'
                ]
              },
              query: 'client_callable=true^active=true^scriptLIKE{target}\'^ORscriptLIKE{ta'
                  + 'rget}"',
              fields: 'sys_id', limit: 1000, count: true, via: 'plain',
              page: { rule: 'check', max: 50 }
            },
            {
              id: 'routes_to_admin.writers.rest_operations', section: 'routes_to_admin',
              kind: 'table', table: 'sys_ws_operation',
              when: {
                needs: ['sys_ws_operation.active', 'sys_ws_operation.operation_script']
              },
              query: 'active=true^operation_scriptLIKE{target}',
              fields: 'sys_id,name,http_method,requires_acl_authorization,web_service_defin'
                  + 'ition,web_service_definition.name,{RT_ORIGIN}',
              limit: 1000, count: true, via: 'plain', page: { rule: 'check', max: 50 }
            },
            {
              id: 'routes_to_admin.writers.rest_operations_quoted',
              section: 'routes_to_admin', kind: 'table', table: 'sys_ws_operation',
              when: {
                needs: ['sys_ws_operation.active', 'sys_ws_operation.operation_script']
              },
              query: 'active=true^operation_scriptLIKE{target}\'^ORoperation_scriptLIKE{tar'
                  + 'get}"',
              fields: 'sys_id', limit: 1000, count: true, via: 'plain',
              page: { rule: 'check', max: 50 }
            }
          ]
        },
        {
          id: 'routes_to_admin.creators', section: 'routes_to_admin', kind: 'table',
          table: 'sys_user',
          when: { all: [{ value: 'rtCreators' }, { needs: ['sys_user.user_name'] }] },
          each: { over: 'rtCreators', chunk: 100, as: 'names' },
          query: 'user_nameIN{names}^user_nameISNOTEMPTY', fields: 'user_name', limit: 1000,
          count: true, via: 'plain', page: { rule: 'check', max: 50 }
        },
        {
          id: 'transaction_log.counts', section: 'transaction_log', kind: 'table',
          table: 'syslog_transaction', each: { over: 'wsAdmins', as: 'user' },
          query: 'sys_created_by={user}^sys_created_on>={since90}',
          fields: 'sys_id,sys_created_by,sys_created_on', limit: 1, count: true,
          via: 'secure', off: { flag: 'READ_TRANSACTION_LOG' }
        }
      ]
    }

    // --- The read plan: values computed between reads ------------------------
    // GENERATED INTO tools/bundle.js from tools/bundle-src/plan-values.js.
    // Each function is named by the plan (read-plan.json, `values`) and gets
    // the answers the plan lists for it, nothing else. None reads anything.
    var PLAN_VALUES = {}

    // The rows of a kept answer, or null when it holds none: a read that did
    // not run, a refused read, a check read that did not complete.
    function planRowsOf(kept) {
        if (kept === null) {
            return null
        }
        if (kept.rows !== undefined) {
            return kept.rows
        }
        return kept.error ? null : kept.result
    }

    // The identity read lacks a build tag or an instance id.
    PLAN_VALUES.identityIncomplete = function (ident) {
        var gotTag = false
        var gotId = false
        var list = planRowsOf(ident)
        if (list !== null) {
            for (var n = 0; n < list.length; n++) {
                var ir = list[n]
                if (ir.name === 'glide.buildtag.last' && ir.value) {
                    gotTag = true
                }
                if (ir.name === 'glide.buildtag' && ir.value) {
                    gotTag = true
                }
                if (ir.name === 'instance_id' && ir.value) {
                    gotId = true
                }
            }
        }
        return !gotTag || !gotId
    }

    // The names the rows carry, each once, sorted.
    PLAN_VALUES.namesSorted = function (kept) {
        var found = []
        var list = planRowsOf(kept)
        if (list !== null) {
            for (var r = 0; r < list.length; r++) {
                if (found.indexOf(list[r].name) === -1) {
                    found.push(list[r].name)
                }
            }
        }
        found.sort()
        return found
    }

    // The sys_id of every row that has one, sorted. No format check.
    PLAN_VALUES.idsSorted = function (kept) {
        var ids = []
        var list = planRowsOf(kept)
        if (list !== null) {
            for (var i = 0; i < list.length; i++) {
                var id = list[i].sys_id
                if (id) {
                    ids.push(String(id))
                }
            }
        }
        ids.sort()
        return ids
    }

    // The capture time minus 90 days, as the instance writes a date.
    PLAN_VALUES.ninetyDaysBefore = function (capturedMs) {
        var day = 24 * 60 * 60 * 1000
        var since = new Date(capturedMs - 90 * day).toISOString()
        return since.slice(0, 19).replace('T', ' ')
    }

    // The admins marked web-service-only whose name is safe in a query, sorted.
    PLAN_VALUES.webServiceOnlyAdmins = function (wsa) {
        var users = []
        var list = planRowsOf(wsa)
        if (list === null) {
            return users
        }
        for (var w = 0; w < list.length; w++) {
            var wr = list[w]
            var wu = wr['user.user_name']
            var flag = String(wr['user.web_service_access_only'])
            var safeName = wu && !/[\^,=]/.test(wu)
            if (safeName && flag === 'true') {
                if (users.indexOf(wu) === -1) {
                    users.push(wu)
                }
            }
        }
        users.sort()
        return users
    }

    // Both posture reads were refused for want of permission.
    PLAN_VALUES.bothRefused = function (one, other) {
        var a = one.error && one.error.code === 'INSUFFICIENT_PERMISSIONS'
        var b = other.error && other.error.code === 'INSUFFICIENT_PERMISSIONS'
        return a && b ? true : false
    }

    // The probe's table read returned sn_aia_agent.
    PLAN_VALUES.namesAgentTable = function (dbo) {
        var list = planRowsOf(dbo)
        if (list !== null) {
            for (var d = 0; d < list.length; d++) {
                if (list[d].name === 'sn_aia_agent') {
                    return true
                }
            }
        }
        return false
    }

    // The table names the rows carry, as text, each once, sorted.
    PLAN_VALUES.tableNamesSorted = function (kept) {
        var names = []
        var list = planRowsOf(kept)
        if (list !== null) {
            for (var t = 0; t < list.length; t++) {
                var nm = list[t].name
                if (nm && names.indexOf(String(nm)) === -1) {
                    names.push(String(nm))
                }
            }
        }
        names.sort()
        return names
    }

    // sys_user has both columns the user count needs: active and sys_domain.
    PLAN_VALUES.hasActiveAndDomain = function (kept) {
        var seen = {}
        var list = planRowsOf(kept)
        if (list !== null) {
            for (var d = 0; d < list.length; d++) {
                seen[list[d].element] = true
            }
        }
        return seen.sys_domain && seen.active ? true : false
    }

    // The names the read returned, as text, in the order it returned them.
    PLAN_VALUES.namesAsText = function (kept) {
        var have = []
        var list = planRowsOf(kept)
        if (list !== null) {
            for (var a = 0; a < list.length; a++) {
                have.push(String(list[a].name))
            }
        }
        return have
    }

    // A cell as text: a reference's value, '' for none.
    function planText(v) {
        if (v && typeof v === 'object') {
            return v.value === undefined || v.value === null
                ? '' : String(v.value)
        }
        return v === undefined || v === null ? '' : String(v)
    }

    // The 32-hex ids a column of the rows carries, each once, sorted.
    function planIds(rows, field) {
        var seen = {}
        var out = []
        for (var i = 0; i < rows.length; i++) {
            var id = planText(rows[i][field])
            if (id && /^[0-9a-f]{32}$/.test(id) && !seen[id]) {
                seen[id] = true
                out.push(id)
            }
        }
        out.sort()
        return out
    }

    // The target table an ACL name is on: the table itself or one of its
    // fields. null for any other name.
    function planTargetOf(name, targets) {
        for (var i = 0; i < targets.length; i++) {
            if (name === targets[i] || name.indexOf(targets[i] + '.') === 0) {
                return targets[i]
            }
        }
        return null
    }

    // Security Center is not known to be absent: its scope row was read
    // whole and is active, or the read cannot say.
    PLAN_VALUES.scopeNotAbsent = function (scope) {
        var installed = null
        if (!scope.error && scope.total !== null) {
            var list = scope.result
            var whole = list.length >= scope.total
            if (scope.total <= 1 && whole) {
                installed = false
                for (var i = 0; i < list.length; i++) {
                    if (planText(list[i].active).toLowerCase() === 'true') {
                        installed = true
                    }
                }
            }
        }
        return installed !== false
    }

    // Every column the plan asks of the named tables is in the dictionary
    // rows read. `fields` lists each table's columns.
    PLAN_VALUES.columnsConfirmed = function (dict, fields, names) {
        var list = planRowsOf(dict)
        if (list === null) {
            return false
        }
        var have = {}
        for (var d = 0; d < list.length; d++) {
            have[planText(list[d].name) + '.' + planText(list[d].element)] = true
        }
        for (var n = 0; n < names.length; n++) {
            for (var f = 0; f < fields.length; f++) {
                if (fields[f].table === names[n]) {
                    var each = fields[f].fields.split(',')
                    for (var e = 0; e < each.length; e++) {
                        if (!have[names[n] + '.' + each[e]]) {
                            return false
                        }
                    }
                }
            }
        }
        return true
    }

    // The id of the newest scan in state complete, when it is 32 hex
    // characters; '' otherwise.
    PLAN_VALUES.newestCompleteScan = function (results) {
        var list = planRowsOf(results)
        var rid = null
        if (list === null) {
            list = []
        }
        for (var i = 0; i < list.length; i++) {
            if (planText(list[i].state) === 'complete') {
                rid = planText(list[i].sys_id)
                break
            }
        }
        return rid !== null && /^[0-9a-f]{32}$/.test(rid) ? rid : ''
    }

    // The tables and columns the two routes reads confirmed. Nothing is
    // confirmed unless both completed.
    PLAN_VALUES.tablesAndColumns = function (tables, columns) {
        var out = { ok: false, have: {}, col: {} }
        var t = planRowsOf(tables)
        var c = planRowsOf(columns)
        out.ok = t !== null && c !== null
        if (out.ok) {
            for (var i = 0; i < t.length; i++) {
                out.have[planText(t[i].name)] = true
            }
            for (var j = 0; j < c.length; j++) {
                out.col[planText(c[j].name) + '.' + planText(c[j].element)] = true
            }
        }
        return out
    }

    // The role id the rows name, when they name exactly one; '' otherwise.
    PLAN_VALUES.theOneRoleId = function (ref) {
        var list = planRowsOf(ref)
        var ids = list === null ? [] : planIds(list, 'role')
        return ids.length === 1 ? ids[0] : ''
    }

    // The read completed and returned no row.
    PLAN_VALUES.readAndEmpty = function (ref) {
        var list = planRowsOf(ref)
        return list !== null && list.length === 0
    }

    // security_admin's id: from its holders, or, when nobody holds it and the
    // fallback read ran, from the ACL role rows that name it - unless that
    // read matched as many rows as the whole table (`all`).
    PLAN_VALUES.roleIdOrFallback = function (ref, fallback, all) {
        var list = planRowsOf(ref)
        var ids = list === null ? [] : planIds(list, 'role')
        var id = ids.length === 1 ? ids[0] : ''
        if (fallback === null) {
            return id
        }
        var whole = typeof fallback.total === 'number'
            && typeof all === 'number'
            && all > 0 && fallback.total >= all
        if (!fallback.error && typeof fallback.total === 'number' && !whole) {
            var fb = planIds(fallback.result, 'sys_user_role')
            id = fb.length === 1 ? fb[0] : ''
        }
        return id
    }

    // The columns of the ACL read: two are asked only where the instance
    // has them.
    PLAN_VALUES.aclColumns = function (confirmed, origin) {
        var f = 'sys_id,name,operation,operation.name,type,type.name,advanced,'
        if (confirmed.col['sys_security_acl.decision_type']) {
            f += 'decision_type,'
        }
        if (confirmed.col['sys_security_acl.security_attribute']) {
            f += 'security_attribute,'
        }
        return f + origin
    }

    // The create and write ACLs on the target tables and their fields.
    PLAN_VALUES.createAndWriteAcls = function (acls, targets) {
        var out = []
        var list = planRowsOf(acls)
        for (var i = 0; list !== null && i < list.length; i++) {
            var op = planText(list[i]['operation.name'])
            var on = planTargetOf(planText(list[i].name), targets)
            if ((op === 'create' || op === 'write') && on) {
                out.push(list[i])
            }
        }
        return out
    }

    PLAN_VALUES.rowIds = function (rows) {
        return planIds(rows, 'sys_id')
    }

    // The role ids the ACL role rows name.
    PLAN_VALUES.roleIdsNamed = function (roleRows) {
        var list = planRowsOf(roleRows)
        return planIds(list === null ? [] : list, 'sys_user_role')
    }

    // The roles an allowing create or write ACL on the first target table
    // names, admin and security_admin aside.
    PLAN_VALUES.delegatingRoles = function (acls, roleRows, admin, sec, targets) {
        var allow = {}
        for (var i = 0; i < acls.length; i++) {
            var deny = planText(acls[i].decision_type).indexOf('deny') === 0
            var primary = planTargetOf(planText(acls[i].name), targets) === targets[0]
            if (primary && !deny) {
                allow[planText(acls[i].sys_id)] = true
            }
        }
        var list = planRowsOf(roleRows)
        if (list === null) {
            list = []
        }
        var rows = []
        for (var j = 0; j < list.length; j++) {
            if (allow[planText(list[j].sys_security_acl)]) {
                rows.push(list[j])
            }
        }
        var all = planIds(rows, 'sys_user_role')
        var out = []
        for (var k = 0; k < all.length; k++) {
            if (all[k] !== admin && all[k] !== sec) {
                out.push(all[k])
            }
        }
        return out
    }

    // The target tables that lead to admin on this instance, in the plan's
    // order: role grants always; group roles and memberships when a group
    // holds admin; containment when a role contains admin.
    PLAN_VALUES.liveTargets = function (admin, groups, contains, targets) {
        var live = {}
        live[targets[0]] = true
        var g = planRowsOf(groups)
        if (admin && g !== null && g.length > 0) {
            live.sys_group_has_role = true
            live.sys_user_grmember = true
        }
        var c = planRowsOf(contains)
        for (var i = 0; admin && c !== null && i < c.length; i++) {
            if (planText(c[i].contains) === admin) {
                live.sys_user_role_contains = true
            }
        }
        var out = []
        for (var t = 0; t < targets.length; t++) {
            if (live[targets[t]]) {
                out.push(targets[t])
            }
        }
        return out
    }

    // Who made the global-package rows among the ACLs and the script
    // includes: names safe in a query, each once, sorted.
    PLAN_VALUES.globalCreators = function (acls, includes) {
        var inc = planRowsOf(includes)
        var made = acls.concat(inc === null ? [] : inc)
        var by = {}
        var names = []
        for (var i = 0; i < made.length; i++) {
            var who = planText(made[i].sys_created_by)
            who = who.replace(/^\s+|\s+$/g, '')
            if (planText(made[i].sys_package) === 'global' && who
                && /^[^^,=]+$/.test(who) && !by[':' + who]) {
                by[':' + who] = true
                names.push(who)
            }
        }
        names.sort()
        return names
    }

    // --- The read plan's interpreter -------------------------------------------
    // GENERATED INTO tools/bundle.js from tools/bundle-src/plan-interpreter.js.
    // Walks the steps of the plan in order: the gate (`when`), the fan-out
    // (`each`), the templates, the paging rule, the kept answer (`bind`). It
    // reads nothing itself: every request goes through the host. Its whole
    // state is the one object planOpen returns, and planStep makes one request
    // and comes back.
    function planOpen() {
        return {
            si: 0, g: null, l: null, sec: '', kept: {}, vals: {},
            check: { counted: {}, total: {} }
        }
    }

    // A kept answer or a computed value, by name; null for the answer of a
    // step that did not run. A value is computed once, from the answers,
    // values and constants the plan lists for it, and two facts of the run:
    // the capture time, and a table's unfiltered count.
    function planValue(plan, host, ps, name) {
        if (ps.kept.hasOwnProperty(name)) {
            return ps.kept[name]
        }
        if (ps.vals.hasOwnProperty(name)) {
            return ps.vals[name]
        }
        var def = null
        for (var i = 0; i < plan.values.length; i++) {
            if (plan.values[i].name === name) {
                def = plan.values[i]
            }
        }
        if (def === null) {
            return null
        }
        var args = []
        for (var a = 0; a < def.from.length; a++) {
            var f = def.from[a]
            if (f.indexOf('@counted.') === 0) {
                args.push(ps.check.total[f.slice(9)])
            } else if (f.charAt(0) === '@') {
                args.push(host.fact[f.slice(1)])
            } else {
                args.push(planLookup(plan, host, ps, {}, f))
            }
        }
        var v = PLAN_VALUES[def.fn](args[0], args[1], args[2], args[3], args[4])
        ps.vals[name] = v
        return v
    }

    // A name in a template or a gate: a loop item, a constant, or a value.
    function planLookup(plan, host, ps, scope, name) {
        if (scope.hasOwnProperty(name)) {
            return scope[name]
        }
        if (plan.consts.hasOwnProperty(name)) {
            return plan.consts[name]
        }
        return planValue(plan, host, ps, name)
    }

    // A template with every {name} and {name.key} filled in. A list is joined
    // with commas.
    function planFill(plan, host, ps, scope, text) {
        var out = ''
        var at = 0
        for (;;) {
            var open = text.indexOf('{', at)
            if (open === -1) {
                break
            }
            var close = text.indexOf('}', open)
            var name = text.slice(open + 1, close)
            var dot = name.indexOf('.')
            var v = null
            if (dot === -1) {
                v = planLookup(plan, host, ps, scope, name)
            } else {
                v = planLookup(plan, host, ps, scope, name.slice(0, dot))
                v = v[name.slice(dot + 1)]
            }
            out += text.slice(at, open) + (isArray(v) ? v.join(',') : String(v))
            at = close + 1
        }
        return out + text.slice(at)
    }

    // A list with an item in it, a text that is not empty, or true.
    function planTrue(v) {
        if (isArray(v)) {
            return v.length > 0
        }
        return v === true || (typeof v === 'string' && v !== '')
    }

    // A step's gate. `path` is the table the step reads.
    function planWhen(plan, host, ps, scope, w, path) {
        if (w === undefined) {
            return true
        }
        var i = 0
        var a = null
        if (w.all !== undefined) {
            for (i = 0; i < w.all.length; i++) {
                if (!planWhen(plan, host, ps, scope, w.all[i], path)) {
                    return false
                }
            }
            return true
        }
        if (w.needs !== undefined) {
            // the table and every column named were confirmed by the two
            // reads the plan names under `confirmed`
            a = planValue(plan, host, ps, plan.confirmed)
            if (!a.ok || !a.have[path]) {
                return false
            }
            for (i = 0; i < w.needs.length; i++) {
                if (!a.have[w.needs[i].split('.')[0]] || !a.col[w.needs[i]]) {
                    return false
                }
            }
            return true
        }
        if (w.uncounted !== undefined) {
            return !ps.check.counted.hasOwnProperty(path)
        }
        if (w.ok !== undefined) {
            for (i = 0; i < w.ok.length; i++) {
                a = planValue(plan, host, ps, w.ok[i])
                if (a === null || a.error) {
                    return false
                }
            }
            return true
        }
        if (w.rows !== undefined) {
            a = planValue(plan, host, ps, w.rows)
            return a !== null && !a.error && a.result.length > 0
        }
        if (w.complete !== undefined) {
            return planValue(plan, host, ps, w.complete).rows !== null
        }
        if (w.flag !== undefined) {
            return host.flag[w.flag] === true
        }
        if (w.has !== undefined) {
            a = planValue(plan, host, ps, w.has[0])
            return a.indexOf(planFill(plan, host, ps, scope, w.has[1])) !== -1
        }
        return planTrue(planValue(plan, host, ps, w.value))
    }

    // The items a fan-out runs over: the list itself, or its chunks.
    function planItems(plan, host, ps, scope, each) {
        var list = listOf(planLookup(plan, host, ps, scope, each.over))
        if (each.chunk === undefined) {
            return list
        }
        var out = []
        for (var i = 0; i < list.length; i += each.chunk) {
            out.push(list.slice(i, i + each.chunk))
        }
        return out
    }

    function planParams(plan, host, ps, scope, leaf, offset) {
        var p = {}
        if (leaf.query !== undefined) {
            p.sysparm_query = planFill(plan, host, ps, scope, leaf.query)
        }
        if (leaf.fields !== undefined) {
            p.sysparm_fields = planFill(plan, host, ps, scope, leaf.fields)
        }
        p.sysparm_limit = String(leaf.limit)
        if (offset !== null) {
            p.sysparm_offset = String(offset)
        }
        return p
    }

    function planTable(plan, host, ps, scope, leaf, path, offset) {
        var p = planParams(plan, host, ps, scope, leaf, offset)
        return host.table(path, p, leaf.count, leaf.via === 'plain', leaf.omit)
    }

    // The check rule, one request at a time. When the read has a predicate and
    // the table has not been counted in this run: one unfiltered count first.
    // Then page 0, ordered by sys_id, with the total; then the pages the total
    // asks for, up to the rule's limit, every one of them even after one
    // fails. The rows of every page, or null when page 0 failed or had no
    // total, or any page failed.
    function planCheck(plan, host, ps, scope, leaf, path) {
        var p = ps.l.p
        var query = ''
        if (leaf.query !== undefined) {
            query = planFill(plan, host, ps, scope, leaf.query)
        }
        if (!p.asked) {
            p.asked = true
            if (query !== '' && !ps.check.counted.hasOwnProperty(path)) {
                ps.check.counted[path] = true
                var uc = host.table(path,
                    { sysparm_fields: 'sys_id', sysparm_limit: '1' }, true, true)
                ps.check.total[path] = uc.error ? null : uc.total
                return true
            }
        }
        var page = host.table(path, {
            sysparm_query: query === '' ? 'ORDERBYsys_id' : query + '^ORDERBYsys_id',
            sysparm_fields: planFill(plan, host, ps, scope, leaf.fields),
            sysparm_limit: String(leaf.limit),
            sysparm_offset: String(p.n * leaf.limit)
        }, true, true)
        if (p.n === 0) {
            if (page.error || page.total === null) {
                p.done = true
                return true
            }
            p.total = page.total
            p.needed = Math.ceil(page.total / leaf.limit)
            if (p.needed > leaf.page.max) {
                p.needed = leaf.page.max
            }
            p.got = listOf(page.result).slice()
        } else if (page.error) {
            p.failed = true
        } else {
            p.got = p.got.concat(listOf(page.result))
        }
        p.n += 1
        // "unless a page is left", as 2.6.0's loop has it (cp < needed): a count
        // that is not a number leaves none
        if (!(p.n < p.needed)) {
            p.rows = p.failed ? null : p.got
            p.done = true
        }
        return true
    }

    // What the plan tells the header, at its place in the sequence. Reads
    // nothing.
    function planFact(plan, host, ps, leaf) {
        if (leaf.fact === 'namedReadShort') {
            if (host.namedShort()) {
                host.partial('named_read_short')
            }
            return
        }
        // the state of a narrowed read: read, with the number of reads made;
        // not read, when the read it depends on fell to the time cap;
        // incomplete otherwise
        var first = planValue(plan, host, ps, leaf.from[0])
        var state = 'incomplete'
        if (first.rows === null && host.capped()) {
            state = 'not_read'
        }
        if (first.rows !== null) {
            state = 'read'
        }
        host.narrow(leaf.fact, state, planValue(plan, host, ps, leaf.from[1]).n)
    }

    // The next request of the item at hand, by the step's paging rule. False
    // when the item has no request left.
    function planRequest(plan, host, ps, scope, leaf) {
        var p = ps.l.p
        if (p.done) {
            return false
        }
        var path = planFill(plan, host, ps, scope, leaf.table)
        if (leaf.kind === 'stats') {
            host.stats(path)
            p.done = true
            return true
        }
        if (leaf.kind === 'plain') {
            host.plain(path)
            p.done = true
            return true
        }
        var ans = null
        if (leaf.off !== undefined && host.flag[leaf.off.flag] !== true) {
            // switched off: recorded as not read, and nothing is asked
            host.switchedOff(path, planParams(plan, host, ps, scope, leaf, null))
            p.done = true
            return true
        }
        if (leaf.page === undefined) {
            ans = planTable(plan, host, ps, scope, leaf, path, null)
            if (leaf.then !== undefined && leaf.then.indexOf('named') !== -1) {
                host.named(ans, leaf.limit)
            }
            if (leaf.then !== undefined && leaf.then.indexOf('counts') !== -1) {
                // this read is the table's unfiltered count
                ps.check.counted[path] = true
                ps.check.total[path] = ans.error ? null : ans.total
            }
            p.ans = ans
            p.rows = ans.error ? null : ans.result
            p.done = true
            return true
        }
        if (leaf.page.rule === 'check') {
            return planCheck(plan, host, ps, scope, leaf, path)
        }
        if (leaf.page.rule === 'total') {
            // no offset on page 0; ends on an error, a missing total, the
            // rows seen reaching the largest total, a short page, or the
            // page limit
            ans = planTable(plan, host, ps, scope, leaf, path,
                p.n === 0 ? null : p.n * leaf.limit)
            p.n += 1
            if (ans.error || ans.total === null) {
                p.done = true
                return true
            }
            if (ans.total > p.most) {
                p.most = ans.total
            }
            p.seen += ans.result.length
            if (p.seen >= p.most || ans.result.length < leaf.limit) {
                p.done = true
            } else if (p.n >= leaf.page.max) {
                p.done = true
            }
            return true
        }
        // walk: the offset is always sent; an error ends it, and so does a
        // short page (`short`) or an empty one (`empty`), or the page limit
        ans = planTable(plan, host, ps, scope, leaf, path, p.n * leaf.limit)
        p.n += 1
        if (ans.error) {
            p.done = true
        } else if (leaf.page.stop === 'short' && ans.result.length < leaf.limit) {
            p.done = true
        } else if (leaf.page.stop === 'empty' && ans.result.length === 0) {
            p.done = true
        } else if (p.n >= leaf.page.max) {
            p.done = true
        }
        return true
    }

    // One request of the step at hand. False when the step has none left.
    function planLeafStep(plan, host, ps, scope, leaf) {
        var l = ps.l
        while (l.k < l.items.length) {
            if (leaf.each !== undefined) {
                scope[leaf.each.as] = l.items[l.k]
            }
            if (l.p === null) {
                var path = ''
                if (leaf.kind !== 'fact') {
                    path = planFill(plan, host, ps, scope, leaf.table)
                }
                if (!planWhen(plan, host, ps, scope, leaf.when, path)) {
                    l.k += 1
                    continue
                }
                if (leaf.kind === 'fact') {
                    planFact(plan, host, ps, leaf)
                    l.k += 1
                    continue
                }
                l.n += 1
                l.p = {
                    n: 0, done: false, ans: null, rows: null, asked: false,
                    total: null, needed: 0, got: null, failed: false,
                    most: 0, seen: 0
                }
            }
            if (planRequest(plan, host, ps, scope, leaf)) {
                return true
            }
            l.ans = l.p.ans
            l.total = l.p.total
            if (l.p.rows === null) {
                l.failed = true
            } else {
                l.rows = l.rows.concat(l.p.rows)
            }
            l.p = null
            l.k += 1
        }
        return false
    }

    // What later steps see of a finished step. Nothing, when it did not run.
    // A single read: its answer. A check read: its rows, or null, and its
    // total; with `shortIsNull`, rows fewer than the total are null too. A
    // fan-out: the rows of the items read (`joined`), or null when one of
    // them was not (`all`), and how many items ran. A step of a group keeps
    // the rows of every turn of the group, joined.
    function planKeep(ps, leaf) {
        var l = ps.l
        var rows = l.failed ? null : l.rows
        if (leaf.bind === undefined) {
            return
        }
        if (leaf.each !== undefined) {
            if (leaf.bind.rule === 'joined') {
                rows = l.rows
            }
            ps.kept[leaf.bind.name] = { rows: rows, n: l.n }
            return
        }
        if (l.n === 0) {
            return
        }
        if (leaf.page === undefined) {
            ps.kept[leaf.bind] = l.ans
            return
        }
        if (ps.g !== null) {
            var before = []
            if (ps.kept.hasOwnProperty(leaf.bind.name)) {
                before = ps.kept[leaf.bind.name].rows
            }
            ps.kept[leaf.bind.name] = { rows: rows === null ? before : before.concat(rows) }
            return
        }
        if (leaf.then !== undefined && leaf.then.indexOf('shortIsNull') !== -1) {
            if (rows !== null && rows.length < l.total) {
                rows = null
            }
        }
        ps.kept[leaf.bind] = { rows: rows, total: l.total }
    }

    function planEnter(host, ps, name) {
        if (ps.sec !== name) {
            ps.sec = name
            host.section(name)
        }
    }

    // Makes the next request of the plan among the steps before `last`. True
    // when one was made, false when those steps are done.
    function planStep(plan, host, ps, last) {
        for (;;) {
            if (ps.si >= last) {
                return false
            }
            var top = plan.steps[ps.si]
            var leaf = top
            var scope = {}
            planEnter(host, ps, top.section)
            if (top.group !== undefined) {
                if (ps.g === null) {
                    ps.g = { items: planItems(plan, host, ps, scope, top.each), k: 0, c: 0 }
                }
                if (ps.g.k >= ps.g.items.length) {
                    ps.g = null
                    ps.si += 1
                    continue
                }
                leaf = top.group[ps.g.c]
                scope[top.each.as] = ps.g.items[ps.g.k]
            }
            if (ps.l === null) {
                var items = [null]
                if (leaf.each !== undefined) {
                    items = planItems(plan, host, ps, scope, leaf.each)
                }
                ps.l = {
                    items: items, k: 0, n: 0, p: null, ans: null, rows: [],
                    failed: false, total: null
                }
            }
            if (planLeafStep(plan, host, ps, scope, leaf)) {
                return true
            }
            planKeep(ps, leaf)
            ps.l = null
            if (ps.g === null) {
                ps.si += 1
            } else {
                ps.g.c += 1
                if (ps.g.c >= top.group.length) {
                    ps.g.c = 0
                    ps.g.k += 1
                }
            }
        }
    }

    // Runs the plan up to and including the last step of the named section.
    function planRunThrough(plan, host, ps, name) {
        var last = ps.si
        for (var i = 0; i < plan.steps.length; i++) {
            if (plan.steps[i].section === name) {
                last = i + 1
            }
        }
        while (planStep(plan, host, ps, last)) {
            continue
        }
    }

    // --- The read plan's host ---------------------------------------------------
    // What the interpreter may call: the recorder's reads, the section marker,
    // the short-read rule of named reads, the two switches, and what the plan
    // tells the header (a reason for a partial capture, the state of a
    // narrowed read).
    var narrowed = { dictTableOrigin: { state: 'incomplete', reads: 0 } }
    var planHost = {
        table: table,
        stats: stats,
        plain: plain,
        switchedOff: switchedOff,
        section: section,
        named: named,
        fact: { captured_ms: capturedMs },
        flag: {
            READ_EMPTY_ACLS: READ_EMPTY_ACLS,
            READ_TRANSACTION_LOG: READ_TRANSACTION_LOG
        },
        capped: function () {
            return cappedAt !== null
        },
        namedShort: function () {
            return namedShort
        },
        partial: function (reason) {
            sessionReasons.push(reason)
            partialNotice()
        },
        narrow: function (name, state, reads) {
            narrowed[name].state = state
            narrowed[name].reads = reads
        }
    }
    var planState = planOpen()

    // --- The reads (the plan: tools/bundle-src/read-plan.json) -----------------
    // In the plan's order: the tenant reading, as a connected scan reads it
    // (R-VER-7); the collector's reads; the check reads; the capabilities
    // probe; the AI surface; Security Center; the routes to admin; and last
    // the transaction-log reads, so the time cap stops nothing else.
    planRunThrough(PLAN, planHost, planState, 'transaction_log')

    // --- The document (schema 2) ---------------------------------------------
    // One section per printed line: "<name> <json>". header, timings, then
    // one "read" line per read (a long read goes on over "rows" lines), then
    // "end". Each line's JSON is canonical (keys sorted, no whitespace); the
    // bundle's SHA-256 is taken over "<name> <sha256 of the line's JSON>\n"
    // for every line before "end", in order. No string holds the document.
    function asciiSafe(json) {
        return json.replace(/[\u0020<>&\u007f-\uffff]/g, function (ch) {
            var h = ch.charCodeAt(0).toString(16)
            while (h.length < 4) {
                h = '0' + h
            }
            return '\\u' + h
        })
    }

    function sortKeys(v) {
        if (Object.prototype.toString.call(v) === '[object Array]') {
            var arr = []
            for (var i = 0; i < v.length; i++) {
                arr.push(sortKeys(v[i]))
            }
            return arr
        }
        if (v !== null && typeof v === 'object') {
            var keys = []
            for (var key in v) {
                if (v.hasOwnProperty(key)) {
                    keys.push(key)
                }
            }
            keys.sort()
            var o = {}
            for (var j = 0; j < keys.length; j++) {
                o[keys[j]] = sortKeys(v[keys[j]])
            }
            return o
        }
        return v
    }

    // A reference cell {link, value} is printed as its value when the link is
    // the Table API's own: <base>/api/now/table/<t>/<value>, or
    // <t>?<k>=<value>. `refs` names the field's <t> (and <k>); the advisor
    // rebuilds the link. A field with any other shape is printed as read.
    var TABLE_API = base + '/api/now/table/'

    function refShape(cell) {
        if (cell === null || typeof cell !== 'object') {
            return null
        }
        // exactly {link, value}: any other shape is printed as read
        var ks = []
        for (var ck in cell) {
            if (cell.hasOwnProperty(ck)) {
                ks.push(ck)
            }
        }
        if (ks.length !== 2 || !cell.hasOwnProperty('link')) {
            return null
        }
        if (!cell.hasOwnProperty('value')) {
            return null
        }
        var link = String(cell.link)
        var v = String(cell.value)
        if (link.indexOf(TABLE_API) !== 0 || !v) {
            return null
        }
        var rest = link.substring(TABLE_API.length)
        var slash = rest.length - v.length - 1
        if (slash > 0 && rest.substring(slash) === '/' + v) {
            var t = rest.substring(0, slash)
            if (t.indexOf('/') === -1 && t.indexOf('?') === -1) {
                return { t: t }
            }
        }
        var q = rest.indexOf('?')
        if (q > 0) {
            var tq = rest.substring(0, q)
            var kv = rest.substring(q + 1)
            var eq = kv.indexOf('=')
            if (eq > 0 && kv.substring(eq + 1) === v) {
                return { t: tq, k: kv.substring(0, eq) }
            }
        }
        return null
    }

    function sameShape(a, b) {
        return a.t === b.t && (a.k || '') === (b.k || '')
    }

    // The field's reference shape when every non-empty cell has it, else null
    function columnRef(rows, f) {
        var shape = null
        for (var r = 0; r < rows.length; r++) {
            if (!rows[r].hasOwnProperty(f)) {
                continue
            }
            var cell = rows[r][f]
            if (cell === '') {
                continue
            }
            var sh = refShape(cell)
            if (!sh) {
                return null
            }
            if (shape && !sameShape(shape, sh)) {
                return null
            }
            shape = sh
        }
        return shape
    }

    var PKG = ['sys_package', 'sys_package.name', 'sys_package.sys_class_name']

    // One read -> { head, rows }: the read's facts, its column names (`cols`),
    // and its rows as arrays (null: the field was not returned).
    function encodeRead(r, idx) {
        var head = { i: idx, kind: r.kind, path: r.path, params: r.params }
        if (r.error) {
            head.error = r.error
        }
        if (r.kind === 'stats') {
            head.count = r.count
        }
        if (r.kind === 'plain') {
            head.text = r.text
        }
        if (r.omit) {
            head.omit = r.omit
        }
        // explicit: the instance's script engine takes an EMPTY array as false
        // (run 3 on dev433526 printed every zero-row read without its columns
        // and its total) - never test an array for truthiness here
        if (r.result === undefined || r.result === null) {
            return { head: head, rows: [] }
        }
        head.total_count = r.total_count
        var rows = r.result
        var cols = []
        if (r.params.sysparm_fields) {
            var asked = String(r.params.sysparm_fields).split(',')
            for (var a = 0; a < asked.length; a++) {
                if (!r.omit || r.omit.indexOf(asked[a]) === -1) {
                    cols.push(asked[a])
                }
            }
        } else {
            var seen = {}
            for (var sr = 0; sr < rows.length; sr++) {
                for (var sk in rows[sr]) {
                    if (rows[sr].hasOwnProperty(sk) && !seen[sk]) {
                        seen[sk] = true
                        cols.push(sk)
                    }
                }
            }
            cols.sort()
        }
        var refs = {}
        for (var c = 0; c < cols.length; c++) {
            var shape = columnRef(rows, cols[c])
            if (shape) {
                refs[cols[c]] = shape
            }
        }
        // The package, its name and its class, once per read (`packages`);
        // a row's sys_package cell is its index there.
        var pkg = cols.indexOf(PKG[0]) !== -1
        pkg = pkg && cols.indexOf(PKG[1]) !== -1 && cols.indexOf(PKG[2]) !== -1
        var packages = []
        var pkgIndex = {}
        var out = []
        if (pkg) {
            var kept = []
            for (var k = 0; k < cols.length; k++) {
                if (cols[k] !== PKG[1] && cols[k] !== PKG[2]) {
                    kept.push(cols[k])
                }
            }
            cols = kept
        }
        for (var ri = 0; ri < rows.length; ri++) {
            var row = rows[ri]
            var cells = []
            for (var ci = 0; ci < cols.length; ci++) {
                var f = cols[ci]
                var cell = row.hasOwnProperty(f) ? row[f] : null
                if (cell !== null && refs[f] && typeof cell === 'object') {
                    cell = String(cell.value)
                }
                if (pkg && f === PKG[0]) {
                    var triple = [cell]
                    for (var pj = 1; pj < 3; pj++) {
                        var has = row.hasOwnProperty(PKG[pj])
                        triple.push(has ? row[PKG[pj]] : null)
                    }
                    var tk = JSON.stringify(triple)
                    if (!pkgIndex.hasOwnProperty(tk)) {
                        pkgIndex[tk] = packages.length
                        packages.push(triple)
                    }
                    cell = pkgIndex[tk]
                }
                cells.push(cell)
            }
            out.push(cells)
        }
        head.cols = cols
        head.refs = refs
        if (pkg) {
            head.packages = packages
        }
        return { head: head, rows: out }
    }

    // pack 1.4.7: the name of every ACL operation the reads refer to by id.
    // A core operation's id is its name (read, write, create, delete,
    // execute) and prints as before; any other prints its 32-character id,
    // and its name is looked up here, once, 100 ids a query. Not a recorded
    // read. null: the names were not read - the time cap was reached before
    // the lookup, or the lookup was refused or failed. Never an empty map.
    var SYS_ID = /^[0-9a-f]{32}$/

    function operationIds() {
        var seen = {}
        var ids = []
        for (var oi = 0; oi < reads.length; oi++) {
            var rd = reads[oi]
            if (rd.path !== 'sys_security_acl' || !rd.result) {
                continue
            }
            for (var oj = 0; oj < rd.result.length; oj++) {
                var oc = rd.result[oj].operation
                if (oc !== null && typeof oc === 'object') {
                    oc = oc.value
                }
                if (typeof oc === 'string' && SYS_ID.test(oc) && !seen[oc]) {
                    seen[oc] = true
                    ids.push(oc)
                }
            }
        }
        ids.sort()
        return ids
    }

    function glideOperationNames(ids) {
        var out = []
        var og = new GlideRecordSecure('sys_security_operation')
        if (!og.isValid() || !og.canRead()) {
            return null
        }
        og.addQuery('sys_id', 'IN', ids.join(','))
        og.query()
        while (og.next()) {
            // a name this session may not read arrives here as "null" or
            // empty; operationNames() below records it as null
            out.push({
                sys_id: String(og.getUniqueValue()),
                name: String(og.getValue('name'))
            })
        }
        return out
    }

    function operationNames() {
        if (new Date().getTime() - startMs >= CAP_MS) {
            return null
        }
        var ids = operationIds()
        var names = {}
        for (var ob = 0; ob < ids.length; ob += 100) {
            var chunk = ids.slice(ob, ob + 100)
            var found = null
            try {
                if (hook) {
                    found = hook('operations', 'sys_security_operation', {
                        sysparm_query: 'sys_idIN' + chunk.join(',')
                    })
                } else {
                    found = glideOperationNames(chunk)
                }
            } catch (e) {
                found = null
            }
            if (found === undefined || found === null) {
                return null
            }
            for (var fx = 0; fx < found.length; fx++) {
                var fr = found[fx]
                if (fr && chunk.indexOf(String(fr.sys_id)) !== -1) {
                    // the row came back without a readable name: null
                    var fn = fr.name
                    var noName = fn === null || fn === undefined
                    noName = noName || String(fn) === '' || String(fn) === 'null'
                    names[String(fr.sys_id)] = noName ? null : String(fn)
                }
            }
        }
        return names
    }

    var aclOperations = operationNames()

    var lines = []
    var chain = ''

    function digest(text) {
        return String(new GlideDigest().getSHA256Hex(text)).toLowerCase()
    }

    function line(name, obj) {
        var canonical = JSON.stringify(sortKeys(obj))
        chain += name + ' ' + digest(canonical) + '\n'
        lines.push(name + ' ' + asciiSafe(canonical))
    }

    var duration = new Date().getTime() - startMs
    var serializeStart = new Date().getTime()
    line('header', {
        bundle_schema: BUNDLE_SCHEMA,
        pack_version: PACK_VERSION,
        tool_version: TOOL_VERSION,
        read_empty_acls: READ_EMPTY_ACLS,
        read_transaction_log: READ_TRANSACTION_LOG,
        captured_at: capturedAt,
        instance_url: base,
        instance_id: String(gs.getProperty('instance_id', '')),
        release: {
            build_name: String(gs.getProperty('glide.buildname', '')),
            build_tag: String(gs.getProperty('glide.buildtag.last', '')),
            war: String(gs.getProperty('glide.war', ''))
        },
        executed_by: {
            sys_id: String(gs.getUserID()),
            user_name: String(gs.getUserName())
        },
        session: {
            admin: session.admin,
            scope: session.scope,
            impersonating: session.impersonating,
            props_visible: session.props_visible,
            props_total: session.props_total,
            refused: session.refused,
            partial: sessionReasons.length > 0,
            reasons: sessionReasons
        },
        acl_operations: aclOperations,
        duration_ms: duration,
        cap_ms: CAP_MS,
        capped: cappedAt,
        narrowed: narrowed,
        reads: reads.length
    })
    line('timings', { sections: sections, reads: timings })
    for (var ix = 0; ix < reads.length; ix++) {
        var enc = encodeRead(reads[ix], ix)
        var first = []
        // lengths as printed (escaped): a space prints as six characters
        var size = asciiSafe(JSON.stringify(enc.head)).length
        var rx = 0
        // the first line carries the head and the rows that fit; then rows
        for (; rx < enc.rows.length; rx++) {
            var len = asciiSafe(JSON.stringify(enc.rows[rx])).length + 1
            if (first.length > 0 && size + len > LINE_MAX) {
                break
            }
            size += len
            first.push(enc.rows[rx])
        }
        enc.head.rows = first
        enc.head.parts = 1
        var more = []
        while (rx < enc.rows.length) {
            var chunk = []
            var csize = 20
            for (; rx < enc.rows.length; rx++) {
                var clen = asciiSafe(JSON.stringify(enc.rows[rx])).length + 1
                if (chunk.length > 0 && csize + clen > LINE_MAX) {
                    break
                }
                csize += clen
                chunk.push(enc.rows[rx])
            }
            more.push(chunk)
        }
        enc.head.parts = 1 + more.length
        line('read', enc.head)
        for (var mx = 0; mx < more.length; mx++) {
            line('rows', { i: ix, part: mx + 1, rows: more[mx] })
        }
    }
    var hash = digest(chain)

    gs.print('nowisor bundle schema ' + BUNDLE_SCHEMA)
    gs.print('pack ' + PACK_VERSION)
    gs.print('empty ACL reads ' + (READ_EMPTY_ACLS ? 'ON' : 'OFF'))
    gs.print('transaction log reads ' + (READ_TRANSACTION_LOG ? 'ON' : 'OFF'))
    var iid = String(gs.getProperty('instance_id', ''))
    gs.print('instance ' + base + ' (' + iid + ')')
    gs.print('captured ' + capturedAt + ' reads ' + reads.length)
    gs.print('SHA-256 ' + hash)
    gs.print('reads ms ' + duration + ', serialize and hash ms '
        + (new Date().getTime() - serializeStart))
    if (cappedAt === null) {
        gs.print('time cap ' + (CAP_MS / 1000) + ' s not reached')
    } else {
        gs.print('time cap ' + (CAP_MS / 1000) + ' s REACHED at read '
            + cappedAt.read + ' (' + cappedAt.section + '): the reads after it'
            + ' are recorded as not read, and their checks are UNKNOWN')
    }
    for (var sc = 0; sc < sections.length; sc++) {
        gs.print('section ' + sections[sc].section + ' ms ' + sections[sc].ms
            + ' reads ' + sections[sc].reads)
    }
    var slow = timings.slice(0)
    slow.sort(function (x, y) {
        return y.ms - x.ms
    })
    for (var sl = 0; sl < slow.length && sl < 5; sl++) {
        gs.print('slowest read ' + slow[sl].ms + ' ms ' + slow[sl].path
            + ' offset ' + slow[sl].offset)
    }
    gs.print('Save everything between the two markers as nowisor-scan-bundle.json')
    gs.print('')
    var printStart = new Date().getTime()
    var chars = 0
    gs.print(SEPARATOR)
    for (var pl = 0; pl < lines.length; pl++) {
        chars += lines[pl].length
        gs.print(lines[pl])
    }
    var endLine = { lines: lines.length, sha256: hash }
    gs.print('end ' + asciiSafe(JSON.stringify(endLine)))
    gs.print(END_SEPARATOR)
    gs.print('print ms ' + (new Date().getTime() - printStart) + ', lines '
        + lines.length + ', characters ' + chars)
})()
