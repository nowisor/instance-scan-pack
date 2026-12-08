// Read-only: safe for production use
//
// nowisor bundle tool v2.6.0 - emits nowisor-scan-bundle schema 2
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
    var PACK_VERSION = '1.4.10'
    var TOOL_VERSION = '2.6.0'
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

    function sortedIds(rows) {
        var ids = []
        for (var i = 0; i < rows.length; i++) {
            var id = rows[i].sys_id
            if (id) {
                ids.push(String(id))
            }
        }
        ids.sort()
        return ids
    }

    function roleGated(rows) {
        var ids = sortedIds(rows)
        for (var i = 0; i < ids.length; i += 100) {
            var chunk = ids.slice(i, i + 100)
            table('sys_security_acl_role', {
                sysparm_query: 'sys_security_aclIN' + chunk.join(','),
                sysparm_fields: 'sys_security_acl',
                sysparm_limit: '5000'
            })
        }
    }

    function nameOr(names) {
        var parts = []
        for (var i = 0; i < names.length; i++) {
            parts.push('name=' + names[i])
        }
        return parts.join('^OR')
    }

    // --- The collector's reads (lib/sn-client.js collectSnapshot) ------------
    var HARDENING = ['glide.script.use.sandbox', 'glide.security.use_csrf_token']
    HARDENING.push('glide.basicauth.required.scriptedprocessor')
    HARDENING.push('glide.ui.session_timeout')
    HARDENING.push('glide.security.strict_elevate_privilege')
    HARDENING.push('glide.ui.secure_cookies')
    HARDENING.push('glide.security.file.mime_type.validation')
    HARDENING.push('glide.attachment.role')

    var SESSION = ['glide.ui.session_timeout', 'glide.authenticate.multifactor']
    SESSION.push('glide.authenticate.external')
    SESSION.push('glide.authenticate.multisso.enabled')

    var ENC_PLUGINS = ['com.glide.encryption.core', 'com.snc.db_encryption']
    ENC_PLUGINS.push('com.glide.column_encryption')

    var API_AUTH = ['api', 'soap', 'scriptedprocessor', 'jsonv2', 'csv', 'excel']
    API_AUTH.push('importprocessor')
    API_AUTH.push('pdf')
    API_AUTH.push('rss')
    API_AUTH.push('schema')
    API_AUTH.push('unl')
    API_AUTH.push('wsdl')
    API_AUTH.push('xml')
    API_AUTH.push('xsd')
    API_AUTH.push('xmloutputprocessor')
    API_AUTH.push('databrokerrestapiprocessor')
    for (var a = 0; a < API_AUTH.length; a++) {
        API_AUTH[a] = 'glide.basicauth.required.' + API_AUTH[a]
    }


    var LIKE_PATTERNS = ['eval(', 'new Function(', 'GlideEvaluator']
    LIKE_PATTERNS.push('GlideScopedEvaluator')

    var ADMIN_Q = 'role.name=admin^state=active^user.active=true'
    var SECADMIN_Q = 'role.name=security_admin^state=active^user.active=true'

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

    // --- The tenant reading (lib/ncf/tenant-schema-extractor.js) ------------
    // First, as a connected scan reads it (R-VER-7): it verifies every rule
    // identifier, so a run the time cap stops later keeps the checks whose
    // reads it made (pack 1.3.12).
    section('reading')
    var TARGET_TABLES = ['sys_security_acl', 'sys_security_acl_role']
    TARGET_TABLES.push('sys_user', 'sys_user_has_role', 'sys_user_group')
    TARGET_TABLES.push('sys_user_grmember', 'sys_group_has_role')
    TARGET_TABLES.push('sys_properties', 'sys_script', 'sys_script_include')
    TARGET_TABLES.push('sys_script_fix', 'sys_script_client', 'sysauto_script')
    TARGET_TABLES.push('sys_trigger', 'oauth_entity', 'oauth_credential')
    TARGET_TABLES.push('oauth_entity_profile', 'oauth_entity_scope')
    TARGET_TABLES.push('sys_ws_definition', 'sys_ws_operation', 'sys_hub_flow')
    TARGET_TABLES.push('sys_processor', 'discovery_credentials', 'sa_credential')
    TARGET_TABLES.push('sys_plugins', 'v_plugin', 'sys_attachment', 'sys_email')
    TARGET_TABLES.push('sys_email_account', 'sys_db_object', 'sys_dictionary')
    TARGET_TABLES.push('sys_documentation', 'sysevent_email_action')
    TARGET_TABLES.push('sysevent_register', 'sys_auth_profile')
    TARGET_TABLES.push('sys_certificate', 'sys_rest_message')
    TARGET_TABLES.push('sys_rest_message_fn', 'sso_saml2_configuration')
    TARGET_TABLES.push('sys_impersonation_log')

    var idq = 'name=glide.buildtag.last^ORname=glide.buildtag'
    idq += '^ORname=instance_id^ORname=instance_name'
    var ident = named(table('sys_properties', {
        sysparm_query: idq,
        sysparm_fields: 'name,value',
        sysparm_limit: '10'
    }, true), 10)
    var gotTag = false
    var gotId = false
    if (!ident.error) {
        for (var n = 0; n < ident.result.length; n++) {
            var ir = ident.result[n]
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
    if (!gotTag || !gotId) {
        plain('/stats.do')
    }
    var found = []
    for (var c = 0; c < TARGET_TABLES.length; c += 80) {
        var tchunk = TARGET_TABLES.slice(c, c + 80)
        var tr = table('sys_db_object', {
            sysparm_query: 'nameIN' + tchunk.join(','),
            sysparm_fields: 'name,label,super_class,sys_scope',
            sysparm_limit: '500'
        })
        if (!tr.error) {
            for (var r = 0; r < tr.result.length; r++) {
                if (found.indexOf(tr.result[r].name) === -1) {
                    found.push(tr.result[r].name)
                }
            }
        }
    }
    found.sort()
    var FIELDS = 'name,element,column_label,internal_type,max_length,'
    FIELDS += 'mandatory,read_only,reference'
    for (var f = 0; f < found.length; f += 40) {
        var fchunk = found.slice(f, f + 40)
        table('sys_dictionary', {
            sysparm_query: 'nameIN' + fchunk.join(',') + '^element!=NULL',
            sysparm_fields: FIELDS,
            sysparm_limit: '10000'
        })
    }
    var offset = 0
    for (var pg = 0; pg < 10; pg++) {
        // Password-typed properties are never read (WI-CONN-1): the app's
        // fingerprint skips them, and the connection role cannot read them.
        var props = table('sys_properties', {
            sysparm_query: 'type!=password^type!=password2',
            sysparm_fields: 'name,value,type',
            sysparm_limit: '5000',
            sysparm_offset: String(offset)
        })
        if (props.error || props.result.length < 5000) {
            break
        }
        offset += 5000
    }
    // pack 1.3.10: sys_scope with its private flag and its vendor
    var INV_BASE = 'name,version,active,scope,sys_id'
    // pack 1.3.12: sys_scope (a required source) before sys_store_app
    // pack 1.4.7: a GlideRecordSecure read prints a field the session may
    // not read as empty. `scope` is such a field for a session that is not an
    // admin's: every row then prints an empty scope. An admin run prints it
    // on every row; the `session` line says which kind of run this was.
    var INV = [['sys_scope', INV_BASE + ',private,vendor'], ['sys_store_app', INV_BASE]]
    for (var iv = 0; iv < INV.length; iv++) {
        var itab = INV[iv][0]
        stats(itab)
        for (var ip = 0; ip < 50; ip++) {
            var page = table(itab, {
                sysparm_fields: INV[iv][1],
                sysparm_limit: '2000',
                sysparm_offset: String(ip * 2000)
            })
            if (page.error || page.result.length === 0) {
                break
            }
        }
    }


    // pack 1.3.12 (owner ruling (a), 2026-10-19): the plugin list is read from
    // sys_plugins, counted - a required source of an upload's reading. v_plugin
    // is never read: it is a view the platform rebuilds on a cold read (166 s
    // and 207 s on dev433526), which no time cap can bound once started. The
    // advisor answers its own v_plugin reads from this one (R-VER-7, upload).
    // `description` asked and not read: nothing uses it
    var plugins = table('sys_plugins', {
        sysparm_fields: 'sys_id,name,source,active,description,version',
        sysparm_limit: '2000'
    }, true, false, ['description'])

    section('collector')
    // hardening
    // pack 1.4.7: every read of properties by name is counted, so a row the
    // session was not given shows as rows below the count, never as "not set"
    var hard = named(table('sys_properties', {
        sysparm_query: nameOr(HARDENING),
        sysparm_fields: 'name,value',
        sysparm_limit: '50'
    }, true), 50)
    if (!hard.error) {
        table('sys_properties', {
            sysparm_query: 'nameLIKEpassword^ORnameLIKEcredential^ORnameLIKEsecret'
                + '^ORnameLIKEapi_key',
            sysparm_fields: 'name',
            sysparm_limit: '1'
        }, true)
    }
    // ACL summary
    // pack 1.3.10: with the origin fields, so an upload without ACL-001's
    // paged reads still splits the first 500 by origin
    // pack 1.3.12: `type` asked (the advisor's read names it) and not read:
    // nothing uses it
    var cand = table('sys_security_acl', {
        sysparm_query: 'active=true^conditionISEMPTY^scriptISEMPTY',
        sysparm_fields: 'sys_id,name,type,operation,sys_package,'
            + 'sys_package.name,sys_package.sys_class_name,sys_policy,'
            + 'sys_created_on',
        sysparm_limit: '500'
    }, false, false, ['type'])
    if (!cand.error && cand.result.length > 0) {
        roleGated(cand.result)
    }
    table('sys_script_include', {
        sysparm_query: 'client_callable=true^active=true',
        sysparm_fields: 'name,api_name,access',
        sysparm_limit: '200'
    })
    table('sys_script', {
        sysparm_query: 'active=true',
        sysparm_fields: 'sys_id',
        sysparm_limit: '1'
    }, true)
    table('discovery_credentials', {
        sysparm_fields: 'name,type,target_type',
        sysparm_limit: '100'
    })
    // pack 1.4.2 (WI-ISC-1): counted - the Security Center section below
    // reads this answer too, and judges it against its total
    table('sn_vsc_instance_hardening_settings', {
        sysparm_fields: 'harc_name,risk_score,score_impact,compliance_status',
        sysparm_limit: '500'
    }, true)
    // admin role holders
    table('sys_user_has_role', {
        sysparm_query: ADMIN_Q,
        sysparm_fields: 'user.user_name,user.last_login_time,user.name',
        sysparm_limit: '500'
    })
    table('sys_user_has_role', {
        sysparm_query: SECADMIN_Q,
        sysparm_fields: 'sys_id',
        sysparm_limit: '1'
    }, true)
    // pack 1.3.10: each admin holder's web-service-only flag, and for every such
    // account its transactions over 90 days (the count only) - since pack
    // 1.4.6 read in the last section, transaction_log, when switched on
    var wsa = table('sys_user_has_role', {
        sysparm_query: ADMIN_Q,
        sysparm_fields: 'user.user_name,user.web_service_access_only',
        sysparm_limit: '500'
    })
    var wsaUsers = []
    var since90 = ''
    if (!wsa.error) {
        since90 = new Date(capturedMs - 90 * DAY_MS).toISOString()
        since90 = since90.slice(0, 19).replace('T', ' ')
        for (var w = 0; w < wsa.result.length; w++) {
            var wr = wsa.result[w]
            var wu = wr['user.user_name']
            // a name that would rewrite the encoded query is not read
            // (the app does not ask it either)
            var wsaFlag = String(wr['user.web_service_access_only'])
            var safeName = wu && !/[\^,=]/.test(wu)
            if (safeName && wsaFlag === 'true') {
                if (wsaUsers.indexOf(wu) === -1) {
                    wsaUsers.push(wu)
                }
            }
        }
        wsaUsers.sort()
    }
    // OAuth applications (pack 1.3.10: the grant-type columns the instance
    // has - default_grant_type, inbound_grant_type; there is no grant_type)
    table('oauth_entity', {
        sysparm_query: 'active=true',
        sysparm_fields: 'name,type,default_grant_type,inbound_grant_type,'
            + 'access_token_lifespan,refresh_token_lifespan',
        sysparm_limit: '100'
    })
    // identity governance
    var igA = table('sys_user_has_role', {
        sysparm_query: ADMIN_Q,
        sysparm_fields: 'user.user_name,user.name',
        sysparm_limit: '1000'
    })
    var igS = table('sys_user_has_role', {
        sysparm_query: SECADMIN_Q,
        sysparm_fields: 'user.user_name,user.name,user.last_login_time',
        sysparm_limit: '1000'
    })
    var igO = table('oauth_entity', {
        sysparm_query: 'active=true',
        sysparm_fields: 'sys_id,name,type,access_token_lifespan,'
            + 'refresh_token_lifespan',
        sysparm_limit: '500'
    })
    if (!igA.error && !igS.error && !igO.error) {
        var since = new Date(capturedMs - 90 * DAY_MS).toISOString()
        since = since.slice(0, 19).replace('T', ' ')
        table('oauth_credential', {
            sysparm_query: 'type=access_token^sys_created_on>=' + since,
            sysparm_fields: 'peer',
            sysparm_limit: '10000'
        })
    }
    // knowledge base access: the check reads below (pack 1.3.10)
    table('ecc_agent', {
        sysparm_query: 'status=Up',
        sysparm_fields: 'name,status,version,host_name,validated',
        sysparm_limit: '50'
    })
    table('sys_db_object', {
        sysparm_query: 'super_class.name=sys_import_set_row',
        sysparm_fields: 'name,label',
        sysparm_limit: '200'
    })
    // dynamic code patterns: the four counted check reads below (pack 1.3.10)
    table('sys_ws_definition', {
        sysparm_query: 'active=true',
        sysparm_fields: 'name,api_id,enforced,version,active,sys_scope.name',
        sysparm_limit: '1000'
    })
    // pack 1.3.12: the 5,000-row active-operation read is gone (nothing
    // read it; the exposure rules read the check read below)
    table('sys_plugins', {
        sysparm_query: 'active=active',
        sysparm_fields: 'name,source',
        sysparm_limit: '500'
    })
    named(table('sys_properties', {
        sysparm_query: nameOr(SESSION),
        sysparm_fields: 'name,value',
        sysparm_limit: '10'
    }, true), 10)
    named(table('sys_properties', {
        sysparm_query: nameOr(API_AUTH),
        sysparm_fields: 'name,value',
        sysparm_limit: '50'
    }, true), 50)
    var dict = 'elementLIKEpassword^ORelementLIKEsecret^ORelementLIKEtoken'
    dict += '^ORelementLIKEkey^ORelementLIKEcredential'
    dict += '^ORcolumn_labelLIKEpassword^ORcolumn_labelLIKEsecret'
    dict += '^ORcolumn_labelLIKEtoken'
    // pack 1.3.12: the untyped 1,000-row secret-name read is gone (nothing
    // read it; DATA-006 reads the typed check read below)
    // DATA-003's encryption plugins: a targeted sys_plugins read, counted
    // (pack 1.3.12, ruling (a): both plugin reads move to sys_plugins) - the
    // advisor answers its v_plugin encryption read from it. Complete whatever
    // the size of the plugin list; the encrypted-field count is read when it
    // answered, as the advisor reads it.
    var enc = table('sys_plugins', {
        sysparm_query: 'sourceIN' + ENC_PLUGINS.join(','),
        sysparm_fields: 'sys_id,name,source,active',
        sysparm_limit: '20'
    }, true)
    if (!enc.error) {
        table('sys_dictionary', {
            sysparm_query: 'internal_type=encrypted_text^ORinternal_type=password2',
            sysparm_fields: 'sys_id',
            sysparm_limit: '1'
        }, true)
    }
    table('sys_rate_limit_rules', {
        sysparm_query: 'active=true',
        sysparm_fields: 'name,sys_id',
        sysparm_limit: '25'
    }, true)
    // No posture at all: the connected scan then asks one control question.
    var aclDenied = cand.error && cand.error.code === 'INSUFFICIENT_PERMISSIONS'
    var propDenied = hard.error && hard.error.code === 'INSUFFICIENT_PERMISSIONS'
    if (aclDenied && propDenied) {
        table('sys_user', { sysparm_fields: 'sys_id', sysparm_limit: '1' })
    }

    // --- Check reads (vsme-app lib/check-reads.js CHECK_READS), pack 1.3.9 ---
    section('check_reads')
    // Made as the advisor's readCheck replays them: the table's unfiltered
    // count, then 1,000-row pages ordered by sys_id, each with the total.
    // Page 0 always; further pages only when the total says there are more
    // rows, at most 50 (the advisor's own cap). Every planned page is recorded
    // even after one fails: the advisor asks for them concurrently, and a page
    // missing from the bundle would refuse the whole upload, not this read.
    // Plain GlideRecord, admin-run.
    var CHECK_PAGE = 1000
    var CHECK_MAX_PAGES = 50
    var unfiltered = {}
    // pack 1.4.8: the count each of those reads recorded, for a read that
    // must tell a predicate that matched the whole table
    var unfilteredTotal = {}

    // pack 1.4.0: a whole-table read (no predicate) orders only, and sends no
    // unfiltered count - there is no predicate to prove parsed
    function checkPage(path, query, fields, offset) {
        var ordered = query ? query + '^ORDERBYsys_id' : 'ORDERBYsys_id'
        return table(path, {
            sysparm_query: ordered,
            sysparm_fields: fields,
            sysparm_limit: String(CHECK_PAGE),
            sysparm_offset: String(offset)
        }, true, true)
    }

    // the count of the last checkRead that answered: a caller that must
    // know its rows are the whole answer compares the two
    var checkTotal = null
    function checkRead(path, query, fields) {
        checkTotal = null
        if (query && !unfiltered.hasOwnProperty(path)) {
            unfiltered[path] = true
            var uc = table(path,
                { sysparm_fields: 'sys_id', sysparm_limit: '1' }, true, true)
            unfilteredTotal[path] = uc.error ? null : uc.total
        }
        var first = checkPage(path, query, fields, 0)
        if (first.error || first.total === null) {
            return null
        }
        checkTotal = first.total
        var needed = Math.ceil(first.total / CHECK_PAGE)
        if (needed > CHECK_MAX_PAGES) {
            needed = CHECK_MAX_PAGES
        }
        // the rows of every page, for a read whose rows the app looks up
        // further; null when a page failed (the app then looks up nothing)
        var rows = listOf(first.result).slice()
        var failed = false
        for (var cp = 1; cp < needed; cp++) {
            var page = checkPage(path, query, fields, cp * CHECK_PAGE)
            if (page.error) {
                failed = true
            } else {
                rows = rows.concat(listOf(page.result))
            }
        }
        return failed ? null : rows
    }

    // EXP-001 / EXP-002 / EXP-005: operations with the checkbox cleared
    var WS_GATE = 'active=true^requires_acl_authorization=false'
    var WS_FIELDS = 'sys_id,name,http_method,operation_uri,relative_path,'
    WS_FIELDS += 'requires_acl_authorization,requires_authentication,'
    WS_FIELDS += 'enforce_acl,sys_policy,sys_created_on,sys_package,'
    WS_FIELDS += 'sys_package.name,sys_package.sys_class_name,'
    WS_FIELDS += 'web_service_definition,web_service_definition.name,'
    // pack 1.3.10: the definition's namespace and whether it is active
    WS_FIELDS += 'web_service_definition.namespace,'
    WS_FIELDS += 'web_service_definition.active'
    checkRead('sys_ws_operation', WS_GATE, WS_FIELDS)
    // R-READ-9: the gate rows in private scopes, and the =false count
    var PRIV = 'sys_package.ref_sys_scope.private'
    checkRead('sys_ws_operation', WS_GATE + '^' + PRIV + '=true', 'sys_id')
    table('sys_ws_operation', {
        sysparm_query: WS_GATE + '^' + PRIV + '=false',
        sysparm_fields: 'sys_id',
        sysparm_limit: '1'
    }, true, true)
    // pack 1.3.10: the reader app's own package, from its health table's row
    checkRead('sys_db_object', 'name=x_nowisor_vsme_health', 'name,sys_package')
    // Origin rule (d): the upgrade windows
    checkRead('sys_upgrade_history', 'upgrade_startedISNOTEMPTY',
        'upgrade_started,upgrade_finished')
    // DATA-006: the secret-name read, typed to the clear-text types
    var DICT_TYPED = dict + '^internal_typeINstring,string_full_utf8,html,'
    DICT_TYPED += 'translated_text'
    var typed = checkRead('sys_dictionary', DICT_TYPED,
        'name,element,column_label,internal_type,sys_scope')

    // --- Check reads added in pack 1.3.10 (WI-ENG-7) -------------------------
    // The origin fields every origin-split rule classifies a record by.
    var ORIGIN = 'sys_package,sys_package.name,sys_package.sys_class_name,'
    ORIGIN += 'sys_policy,sys_created_on'
    // DATA-006: the origin of the table each typed row names - pack 1.3.12:
    // only those tables (the advisor answers its every-table read with them;
    // nothing reads another row), 100 names a read. `narrowed` records how
    // many reads they are; or that the typed read did not complete - because
    // the time cap stopped it (not_read) or for another reason (incomplete).
    var narrowed = { dictTableOrigin: { state: 'incomplete', reads: 0 } }
    if (typed === null && cappedAt !== null) {
        narrowed.dictTableOrigin.state = 'not_read'
    }
    if (typed !== null) {
        narrowed.dictTableOrigin.state = 'read'
        var tnames = []
        for (var tn = 0; tn < typed.length; tn++) {
            var nm = typed[tn].name
            if (nm && tnames.indexOf(String(nm)) === -1) {
                tnames.push(String(nm))
            }
        }
        tnames.sort()
        for (var tc = 0; tc < tnames.length; tc += 100) {
            narrowed.dictTableOrigin.reads += 1
            table('sys_db_object', {
                sysparm_query: 'nameIN' + tnames.slice(tc, tc + 100).join(',')
                    + '^ORDERBYsys_id',
                sysparm_fields: 'name,sys_scope,' + ORIGIN,
                sysparm_limit: '1000'
            }, true, true)
        }
    }
    // INJ-001: one counted read per evaluation pattern
    var INJ_BASE = 'client_callable=true^active=true^scriptLIKE'
    for (var ij = 0; ij < LIKE_PATTERNS.length; ij++) {
        checkRead('sys_script_include', INJ_BASE + LIKE_PATTERNS[ij],
            'sys_id,name,api_name,' + ORIGIN)
    }
    // JOB-001: jobs that run as a named user, with their origin
    checkRead('sysauto_script', 'run_asISNOTEMPTY',
        'name,run_as,run_as.user_name,active,' + ORIGIN)
    // ACL-009: every active base, every Can Read row, the reach signals
    checkRead('kb_knowledge_base', 'active=true', 'sys_id,title,active')
    checkRead('kb_uc_can_read_mtom', 'kb_knowledge_baseISNOTEMPTY',
        'kb_knowledge_base,user_criteria')
    checkRead('user_criteria', 'roleISNOTEMPTY', 'sys_id,role')
    checkRead('sys_user_role', 'name=public', 'sys_id,name')
    checkRead('sp_page', 'idINkb_home,kb_article_view,kb_search', 'id,public')
    // the company code and the no-criteria property, by name, counted
    var OPROPS = 'nameINglide.appcreator.company.code,'
    OPROPS += 'glide.knowman.block_access_with_no_user_criteria'
    named(table('sys_properties', {
        sysparm_query: OPROPS,
        sysparm_fields: 'name,value',
        sysparm_limit: '4'
    }, true), 4)
    // the last of the five reads of properties by name: a short one makes
    // the capture partial, and says so here if nothing said so before
    if (namedShort) {
        sessionReasons.push('named_read_short')
        partialNotice()
    }
    // ACL-003: wildcard rules, with their origin
    checkRead('sys_security_acl', 'active=true^nameLIKE*^ORoperation=*',
        'name,operation,' + ORIGIN)
    // ACL-002 / ACL-008: every active rule with a script, paged with its
    // total (the 2,000-row sample earlier packs sent is not evidence)
    var scripted = checkRead('sys_security_acl', 'active=true^scriptISNOTEMPTY',
        'sys_id,name,operation,script')
    if (scripted !== null) {
        roleGated(scripted)
    }
    // ACL-005: the read rules on the PII tables and their fields
    var PII = 'active=true^operation=read'
    PII += '^nameINsys_user,sn_hr_core_profile'
    PII += '^ORnameSTARTSWITHsys_user.'
    PII += '^ORnameSTARTSWITHsn_hr_core_profile.'
    var piiRead = checkRead('sys_security_acl', PII,
        'sys_id,name,operation,condition,script')
    if (piiRead !== null) {
        roleGated(piiRead)
    }
    // AUDIT-001: the collection row of each baseline table
    var AUD = 'nameINsys_user,sys_user_has_role,sys_user_grmember,'
    AUD += 'discovery_credentials^element=NULL'
    checkRead('sys_dictionary', AUD, 'name,audit')
    // EXP-006 (pack 1.4.5): the four REST_Endpoint gate ACLs and the role
    // rows on them, by the same predicate; whether the domain table exists;
    // whether sys_user carries sys_domain; and, only when it does, the
    // count of active users outside the global domain, web-service-only
    // users included (owner ruling 5, 2026-11-09; != drops empty values,
    // so ISNOTEMPTY first).
    // The app's fallback filter for an unreadable operation.name is a
    // connection read only: this script reads as admin (owner ruling 7)
    var GATE_NAMES = 'Table API,Aggregate API,Attachment API,Import Set API'
    var GATE = 'type.name=REST_Endpoint^operation.name=execute'
    GATE += '^nameIN' + GATE_NAMES
    checkRead('sys_security_acl', GATE,
        'sys_id,name,active,type.name,operation.name,sys_updated_on,'
        + 'sys_updated_by,' + ORIGIN)
    var GATE_ROLES = 'sys_security_acl.type.name=REST_Endpoint'
    GATE_ROLES += '^sys_security_acl.operation.name=execute'
    GATE_ROLES += '^sys_security_acl.nameIN' + GATE_NAMES
    var GATE_ROLE_FIELDS = 'sys_security_acl,sys_security_acl.name,'
    GATE_ROLE_FIELDS += 'sys_security_acl.type.name,'
    GATE_ROLE_FIELDS += 'sys_security_acl.operation.name,'
    GATE_ROLE_FIELDS += 'sys_user_role,sys_user_role.name'
    checkRead('sys_security_acl_role', GATE_ROLES, GATE_ROLE_FIELDS)
    // whether Domain Support is installed: the domain table's row (owner
    // ruling 2, 2026-11-09 - the field and a non-global user alone are on
    // a stock PDI), with sys_user's row, which every instance has
    checkRead('sys_db_object', 'name=domain^ORname=sys_user', 'name')
    // the domain field and the other field the count filters on: the
    // count is sent only when both come back (the advisor's rule)
    var domainRows = checkRead('sys_dictionary',
        'name=sys_user^elementINactive,sys_domain',
        'name,element')
    var domainSeen = {}
    if (domainRows !== null) {
        for (var dr = 0; dr < domainRows.length; dr++) {
            domainSeen[domainRows[dr].element] = true
        }
    }
    if (domainSeen.sys_domain && domainSeen.active) {
        var NON_GLOBAL = 'active=true'
        NON_GLOBAL += '^sys_domainISNOTEMPTY^sys_domain!=global'
        table('sys_user', {
            sysparm_query: NON_GLOBAL,
            sysparm_fields: 'sys_id',
            sysparm_limit: '1'
        }, true, true)
    }
    // ACL-001: the empty rules and the role rows on them, both paged - the
    // largest reads, last
    if (READ_EMPTY_ACLS) {
        var ACL_EMPTY = 'active=true^conditionISEMPTY^scriptISEMPTY'
        checkRead('sys_security_acl', ACL_EMPTY,
            'sys_id,name,operation,' + ORIGIN)
        var ACL_ROLES = 'sys_security_acl.active=true'
        ACL_ROLES += '^sys_security_acl.conditionISEMPTY'
        ACL_ROLES += '^sys_security_acl.scriptISEMPTY'
        checkRead('sys_security_acl_role', ACL_ROLES, 'sys_security_acl')
    }

    // --- The capabilities probe (lib/capabilities-probe.js PROBE_TARGETS) ---
    section('probe')
    var TERMS = ['Now Assist', 'Generative AI', 'AI Agent', 'Control Tower']
    TERMS.push('Build Agent')
    var like = []
    for (var t = 0; t < TERMS.length; t++) {
        like.push('nameLIKE' + TERMS[t])
    }
    var LIKE = like.join('^OR')
    var dbo = table('sys_db_object', {
        sysparm_fields: 'name',
        sysparm_limit: '10',
        sysparm_query: 'nameINsn_aia_agent,sn_mcp_server,sys_mcp_server'
    }, true)
    table('sys_store_app', {
        sysparm_fields: 'name,active,version',
        sysparm_limit: '50',
        sysparm_query: LIKE
    }, true)
    // probe 2: scopes between Store apps and plugins
    table('sys_scope', {
        sysparm_fields: 'name,active',
        sysparm_limit: '50',
        sysparm_query: LIKE
    }, true)
    table('sys_plugins', {
        sysparm_fields: 'name,active',
        sysparm_limit: '50',
        sysparm_query: LIKE
    }, true)
    table('sys_properties', {
        sysparm_fields: 'name',
        sysparm_limit: '1',
        sysparm_query: 'nameLIKEnowassist^ORnameLIKEgenerative_ai^ORnameLIKEsn_aia'
    }, true)
    var hasAgent = false
    if (!dbo.error) {
        for (var d = 0; d < dbo.result.length; d++) {
            if (dbo.result[d].name === 'sn_aia_agent') {
                hasAgent = true
            }
        }
    }
    if (hasAgent) {
        table('sn_aia_agent', { sysparm_fields: 'sys_id', sysparm_limit: '1' }, true)
    }

    // --- The AI surface (vsme-app lib/ai-surface/read-set.js), pack 1.4.0 ----
    // WI-AI-2 Slice 1: the advisor's AI-surface reads, made as it makes them.
    // First which of the AI tables this instance has, with their web-service
    // flag, and whether sys_user carries identity_type; then, for each table
    // the first read returned, its rows (paged, counted, plain GlideRecord) or
    // its count. A table not returned is never read. The 29 tables the Table
    // API does not serve are counted here - a connected scan cannot.
    section('ai_surface')
    var AI_READS = [
        ['sn_aia_agent', '', 'sys_id,name,internal_name,agent_type,channel,'
            + 'record_type,role,instructions,extends,parent,'
            + 'external_agent_configuration,' + ORIGIN],
        ['sn_aia_agent_config', '', 'sys_id,agent,active,public,run_as_user,'
            + 'specialist_enabled'],
        ['sn_aia_tool', '', 'sys_id,name,type,record_type,active,'
            + 'target_document_table,' + ORIGIN],
        ['sn_aia_agent_tool_m2m', '', 'sys_id,agent,tool,active,execution_mode,'
            + 'max_auto_executions,inputs'],
        ['sn_aia_team', '', 'sys_id,name,' + ORIGIN],
        ['sn_aia_team_member', '', 'sys_id,team,agent'],
        ['sn_aia_usecase', '', 'sys_id,name,internal_name,execution_mode,team,'
            + 'record_type,' + ORIGIN],
        ['sn_aia_trigger_configuration', '', 'sys_id,usecase,active,'
            + 'run_as_user,channel,enable_discovery,usecase_discovery,'
            + 'target_table'],
        ['sn_mcp_server_registry', '', 'sys_id,name,label,source,status,'
            + ORIGIN],
        ['sn_mcp_tool_definition', '', 'sys_id,name,active,source,category,'
            + ORIGIN],
        ['sn_mcp_server_tool_definition_assoc', '', 'sys_id,mcp_server,'
            + 'tool_definition,enabled,visibility'],
        ['sn_mcp_server', '', 'sys_id,name,connection_alias'],
        ['sn_mcp_server_tool', '', 'sys_id,name,mcp_server'],
        ['sn_aia_external_agent_provider', '', 'sys_id,name,is_secondary,'
            + 'version'],
        ['sn_aia_external_agent_configuration', '', 'sys_id,name,'
            + 'external_agent_provider,synchronous'],
        // pack 1.4.1 (WI-AI-2 Slice 2, AI-014): threat-analysis configuration
        ['sn_ai_sp_threat_analysis_config', '', 'sys_id,active,sample_size,'
            + 'analysis_type']
    ]
    var AI_IDENTITY = 'identity_typeINai_agent,machine'
    var AI_ID_READS = [
        ['sys_user', AI_IDENTITY, 'sys_id,user_name,identity_type,active'],
        ['sys_user_has_role', 'user.' + AI_IDENTITY
            + '^role.nameINadmin,security_admin^state=active',
            'sys_id,user,role.name']
    ]
    var AI_COUNT_ONLY = ['auth_server_connection_tool_scan_job']
    AI_COUNT_ONLY.push('auth_server_connection_tool_scan_result')
    AI_COUNT_ONLY.push('mcp_auth_scopes')
    AI_COUNT_ONLY.push('np$sys_generative_ai_model_config')
    var AI_GOV = ['ai_asset_virtual', 'ai_configurations_virtual']
    AI_GOV.push('asset_metadata_fields', 'asset_metadata_staging')
    AI_GOV.push('asset_semantic_tag', 'asset_state_lifecycle_mapping')
    AI_GOV.push('enrichment_field_strategy_m2m')
    AI_GOV.push('enrichment_recommendation', 'enrichment_strategy')
    AI_GOV.push('enrichment_target_field', 'enrichment_task')
    AI_GOV.push('m2m_asset_detail_semantic_tag')
    AI_GOV.push('reconcile_duplicate_task')
    AI_GOV.push('reconcile_duplicate_task_detail')
    AI_GOV.push('st_related_variants')
    for (var ag = 0; ag < AI_GOV.length; ag++) {
        AI_COUNT_ONLY.push('sn_ai_governance_' + AI_GOV[ag])
    }
    AI_COUNT_ONLY.push('sn_ai_sp_asset_security_task')
    var AI_AWH = ['client_integration', 'otel_gaic_log', 'policy']
    AI_AWH.push('policy_attributes', 'policy_mapping', 'policy_type')
    for (var aw = 0; aw < AI_AWH.length; aw++) {
        AI_COUNT_ONLY.push('sn_awh_mcp_' + AI_AWH[aw])
    }
    AI_COUNT_ONLY.push('sn_awh_st_mcp_tools_view')
    AI_COUNT_ONLY.push('st_awh_mcp_otel_mcp_servers')
    AI_COUNT_ONLY.push('st_awh_mcp_otel_mcp_tools')
    AI_COUNT_ONLY.push('alm_ai_digital_asset', 'auth_server_connection')
    AI_COUNT_ONLY.push('oauth_entity_scope')
    AI_COUNT_ONLY.push('sys_agent_access_permission_set_configuration')
    AI_COUNT_ONLY.push('sys_agent_access_role_configuration')
    AI_COUNT_ONLY.push('sys_agent_access_role_mapping')
    var aiAsk = []
    for (var ar = 0; ar < AI_READS.length; ar++) {
        if (aiAsk.indexOf(AI_READS[ar][0]) === -1) {
            aiAsk.push(AI_READS[ar][0])
        }
    }
    for (var ac = 0; ac < AI_COUNT_ONLY.length; ac++) {
        if (aiAsk.indexOf(AI_COUNT_ONLY[ac]) === -1) {
            aiAsk.push(AI_COUNT_ONLY[ac])
        }
    }
    aiAsk.sort()
    var aiPresence = table('sys_db_object', {
        sysparm_query: 'nameIN' + aiAsk.join(','),
        sysparm_fields: 'name,ws_access',
        sysparm_limit: '500'
    }, true)
    var aiHave = []
    if (!aiPresence.error) {
        for (var ap = 0; ap < aiPresence.result.length; ap++) {
            aiHave.push(String(aiPresence.result[ap].name))
        }
    }
    var aiColumn = table('sys_dictionary', {
        sysparm_query: 'name=sys_user^element=identity_type',
        sysparm_fields: 'name,element',
        sysparm_limit: '1'
    }, true)
    for (var rr = 0; rr < AI_READS.length; rr++) {
        if (aiHave.indexOf(AI_READS[rr][0]) !== -1) {
            checkRead(AI_READS[rr][0], AI_READS[rr][1], AI_READS[rr][2])
        }
    }
    if (!aiColumn.error && aiColumn.result.length > 0) {
        for (var ir2 = 0; ir2 < AI_ID_READS.length; ir2++) {
            checkRead(AI_ID_READS[ir2][0], AI_ID_READS[ir2][1],
                AI_ID_READS[ir2][2])
        }
    }
    // pack 1.4.1 (AI-001/002/003): two AI properties by name, always read
    checkRead('sys_properties', 'nameINsn_aia.enable_aiagents_discovery,'
        + 'sn_aia.external_agent_guardian_check', 'sys_id,name,value')
    // pack 1.4.1 (AI-015): AI Control Tower's open security tasks, counted
    if (aiHave.indexOf('sn_ai_sp_asset_security_task') !== -1) {
        table('sn_ai_sp_asset_security_task', {
            sysparm_query: 'active=true',
            sysparm_fields: 'sys_id',
            sysparm_limit: '1'
        }, true)
    }
    for (var co = 0; co < AI_COUNT_ONLY.length; co++) {
        if (aiHave.indexOf(AI_COUNT_ONLY[co]) !== -1) {
            table(AI_COUNT_ONLY[co], {
                sysparm_fields: 'sys_id',
                sysparm_limit: '1'
            }, true)
        }
    }

    // --- Security Center (vsme-app lib/isc/read-set.js), pack 1.4.2 ---------
    // pack 1.4.2 (WI-ISC-1): the advisor's Security Center reads, made as it
    // makes them (lib/isc/read.js), in its order and on its conditions. First
    // Security Center's own scope; when it is installed (or the read cannot
    // say), the web-service flags and the dictionary entries of the fields
    // read below; the hardening compliance score when its fields are there;
    // then, when the scan fields are there, the native scans and the check
    // inventory, and for the newest completed scan its findings (paged), the
    // checks it executed and its scores. The hardening settings read is the
    // collector's, made once. No field list names a check's code. Plain
    // GlideRecord queries, each counted. Nothing here starts a scan: run one
    // yourself before running this if you want it in the report (optional).
    section('isc')
    var ISC_FIELDS = [
        ['scan_result', 'number,state,scan_type,finding_count,execution_time'],
        ['scan_check', 'name,active,category,priority'],
        ['scan_finding', 'result,check,muted'],
        ['scan_check_execution', 'result,check'],
        ['scan_score', 'result,category,score'],
        ['sn_vsc_hardening_compliance_scores',
            'harc_score,harc_compliant,harc_collected'],
        ['sn_vsc_instance_hardening_settings', 'compliance_status']
    ]
    var ISC_CORE = ['scan_result', 'scan_check', 'scan_finding']
    ISC_CORE.push('scan_check_execution')
    var ISC_HARD = ['sn_vsc_hardening_compliance_scores']
    ISC_HARD.push('sn_vsc_instance_hardening_settings')
    var ISC_FINDING_PAGE = 1000
    var ISC_FINDING_MAX_PAGES = 20
    var ISC_CHECK_PAGE = 1000
    var ISC_CHECK_MAX_PAGES = 10

    function iscRead(path, params) {
        return table(path, params, true, true)
    }

    function iscText(v) {
        if (v === undefined || v === null) {
            return ''
        }
        if (typeof v === 'object') {
            if (v.value === undefined || v.value === null) {
                return ''
            }
            return String(v.value)
        }
        return String(v)
    }

    // every field the advisor reads on these tables, in the dictionary rows
    function iscVerified(dict, have, names) {
        if (dict.error) {
            return false
        }
        for (var vn = 0; vn < names.length; vn++) {
            for (var vf = 0; vf < ISC_FIELDS.length; vf++) {
                if (ISC_FIELDS[vf][0] === names[vn]) {
                    var vEach = ISC_FIELDS[vf][1].split(',')
                    for (var ve = 0; ve < vEach.length; ve++) {
                        if (!have[names[vn] + '.' + vEach[ve]]) {
                            return false
                        }
                    }
                }
            }
        }
        return true
    }

    var iscScope = iscRead('sys_scope', {
        sysparm_query: 'scope=sn_vsc',
        sysparm_fields: 'scope,version,active',
        sysparm_limit: '1'
    })
    // installed: true / false, or null when the read cannot say (then the
    // reads go on, as the advisor's do)
    var iscInstalled = null
    if (!iscScope.error && iscScope.total !== null) {
        var iscScopeRows = listOf(iscScope.result)
        var iscWhole = iscScopeRows.length >= iscScope.total
        if (iscScope.total <= 1 && iscWhole) {
            iscInstalled = false
            for (var isx = 0; isx < iscScopeRows.length; isx++) {
                var isAct = iscText(iscScopeRows[isx].active).toLowerCase()
                if (isAct === 'true') {
                    iscInstalled = true
                }
            }
        }
    }
    if (iscInstalled !== false) {
        var iscNames = []
        var iscElements = []
        for (var ifx = 0; ifx < ISC_FIELDS.length; ifx++) {
            iscNames.push(ISC_FIELDS[ifx][0])
            var iscEach = ISC_FIELDS[ifx][1].split(',')
            for (var iex = 0; iex < iscEach.length; iex++) {
                if (iscElements.indexOf(iscEach[iex]) === -1) {
                    iscElements.push(iscEach[iex])
                }
            }
        }
        iscRead('sys_db_object', {
            sysparm_query: 'nameIN' + iscNames.join(','),
            sysparm_fields: 'name,ws_access',
            sysparm_limit: String(iscNames.length * 2)
        })
        var iscDictLimit = iscNames.length * iscElements.length
        if (iscDictLimit < 50) {
            iscDictLimit = 50
        }
        var iscDict = iscRead('sys_dictionary', {
            sysparm_query: 'nameIN' + iscNames.join(',')
                + '^elementIN' + iscElements.join(','),
            sysparm_fields: 'name,element',
            sysparm_limit: String(iscDictLimit)
        })
        var iscHave = {}
        if (!iscDict.error) {
            var iscDictRows = listOf(iscDict.result)
            for (var idx = 0; idx < iscDictRows.length; idx++) {
                var idName = iscText(iscDictRows[idx].name)
                var idEl = iscText(iscDictRows[idx].element)
                iscHave[idName + '.' + idEl] = true
            }
        }
        if (iscVerified(iscDict, iscHave, ISC_HARD)) {
            iscRead('sn_vsc_hardening_compliance_scores', {
                sysparm_query: 'ORDERBYDESCharc_collected',
                sysparm_fields: 'harc_score,harc_compliant,harc_collected',
                sysparm_limit: '1'
            })
        }
        if (iscVerified(iscDict, iscHave, ISC_CORE)) {
            var iscResults = iscRead('scan_result', {
                sysparm_query: 'ORDERBYDESCsys_created_on',
                sysparm_fields: 'sys_id,number,state,scan_type,finding_count,'
                    + 'execution_time,sys_created_on',
                sysparm_limit: '100'
            })
            // paged to completion, at most 10 pages, as the advisor pages
            var iscCSeen = 0
            var iscCTotal = 0
            for (var icx = 0; icx < ISC_CHECK_MAX_PAGES; icx++) {
                var iscCPage = {
                    sysparm_query: 'ORDERBYsys_id',
                    sysparm_fields: 'sys_id,name,active,category,priority,'
                        + 'sys_class_name',
                    sysparm_limit: String(ISC_CHECK_PAGE)
                }
                if (icx > 0) {
                    iscCPage.sysparm_offset = String(icx * ISC_CHECK_PAGE)
                }
                var iscC = iscRead('scan_check', iscCPage)
                if (iscC.error || iscC.total === null) {
                    break
                }
                if (iscC.total > iscCTotal) {
                    iscCTotal = iscC.total
                }
                var iscCGot = listOf(iscC.result).length
                iscCSeen += iscCGot
                if (iscCSeen >= iscCTotal || iscCGot < ISC_CHECK_PAGE) {
                    break
                }
            }
            // the newest completed scan: the first complete row of the
            // newest-first read
            var iscRid = null
            var iscRows = []
            if (!iscResults.error) {
                iscRows = listOf(iscResults.result)
            }
            for (var irx = 0; irx < iscRows.length; irx++) {
                if (iscText(iscRows[irx].state) === 'complete') {
                    iscRid = iscText(iscRows[irx].sys_id)
                    break
                }
            }
            if (iscRid !== null && /^[0-9a-f]{32}$/.test(iscRid)) {
                // paged to completion, at most 20 pages, as the advisor pages
                var iscSeen = 0
                var iscTotal = 0
                for (var ipx = 0; ipx < ISC_FINDING_MAX_PAGES; ipx++) {
                    var iscPage = {
                        sysparm_query: 'result=' + iscRid + '^ORDERBYsys_id',
                        sysparm_fields: 'check,muted',
                        sysparm_limit: String(ISC_FINDING_PAGE)
                    }
                    if (ipx > 0) {
                        iscPage.sysparm_offset = String(ipx * ISC_FINDING_PAGE)
                    }
                    var iscF = iscRead('scan_finding', iscPage)
                    if (iscF.error || iscF.total === null) {
                        break
                    }
                    if (iscF.total > iscTotal) {
                        iscTotal = iscF.total
                    }
                    var iscGot = listOf(iscF.result).length
                    iscSeen += iscGot
                    if (iscSeen >= iscTotal || iscGot < ISC_FINDING_PAGE) {
                        break
                    }
                }
                iscRead('scan_check_execution', {
                    sysparm_query: 'result=' + iscRid + '^ORDERBYsys_id',
                    sysparm_fields: 'check',
                    sysparm_limit: '1000'
                })
                // its predicate field verified first, as the advisor does
                if (iscVerified(iscDict, iscHave, ['scan_score'])) {
                    iscRead('scan_score', {
                        sysparm_query: 'result=' + iscRid + '^ORDERBYcategory',
                        sysparm_fields: 'category,score',
                        sysparm_limit: '100'
                    })
                }
            }
        }
    }

    // --- Routes to admin (pack 1.4.8) --------------------------------------
    // What can grant a role (vsme-app lib/routes-to-admin/read-set.js): made
    // after every existing check's reads but the transaction log's (off as
    // shipped, and last), so the time cap stops these first. No
    // script and no condition text is read: a script field is named only
    // in a query. The tables and predicate fields are confirmed first; a
    // read whose field was not confirmed is not made. The script-include
    // and REST-operation reads are made only for the tables that are
    // targets on this instance.
    section('routes_to_admin')
    var RT_T = ['sys_user_has_role', 'sys_group_has_role',
        'sys_user_grmember', 'sys_user_role_contains']
    var RT_ALL = RT_T.concat(['sys_user_role', 'sys_user',
        'sys_security_acl', 'sys_security_acl_role',
        'sys_script_include', 'sys_ws_operation'])
    var RT_DICT = 'nameINsys_user_has_role,sys_user_role,sys_user,'
    RT_DICT += 'sys_security_acl,sys_security_acl_role,'
    RT_DICT += 'sys_group_has_role,sys_user_role_contains,'
    RT_DICT += 'sys_script_include,sys_ws_operation'
    RT_DICT += '^elementINactive,advanced,client_callable,condition,'
    RT_DICT += 'contains,decision_type,group,name,operation,'
    RT_DICT += 'operation_script,requires_acl_authorization,role,script,'
    RT_DICT += 'security_attribute,state,sys_security_acl,sys_user_role,'
    RT_DICT += 'user,user_name'

    function rtVal(v) {
        if (v && typeof v === 'object') {
            return v.value === undefined || v.value === null
                ? '' : String(v.value)
        }
        return v === undefined || v === null ? '' : String(v)
    }

    // an id the instance returns goes into a later query only when it is
    // a sys_id: any other value could carry a query separator. The app
    // holds its own reads to the same rule (lib/routes-to-admin/read-set.js
    // RTA_SYS_ID), so the two paths send the same id lists.
    var RT_SYS_ID = /^[0-9a-f]{32}$/
    function rtIds(rows, field) {
        var seen = {}
        var out = []
        for (var i = 0; i < rows.length; i++) {
            var id = rtVal(rows[i][field])
            if (id && RT_SYS_ID.test(id) && !seen[id]) {
                seen[id] = true
                out.push(id)
            }
        }
        out.sort()
        return out
    }

    // one read per chunk of 100 ids; null when any chunk was not read
    function rtChunked(path, before, ids, after, fields) {
        var rows = []
        var failed = false
        for (var i = 0; i < ids.length; i += 100) {
            var q = before + ids.slice(i, i + 100).join(',') + after
            var got = checkRead(path, q, fields)
            if (got === null) {
                failed = true
            } else {
                rows = rows.concat(got)
            }
        }
        return failed ? null : rows
    }

    function rtTableOf(name) {
        for (var i = 0; i < RT_T.length; i++) {
            if (name === RT_T[i] || name.indexOf(RT_T[i] + '.') === 0) {
                return RT_T[i]
            }
        }
        return null
    }

    // ^OR, not nameIN: nameIN on sys_db_object is the table-origin read
    var rtTables = checkRead('sys_db_object',
        'name=' + RT_ALL.join('^ORname='), 'name')
    var rtFields = checkRead('sys_dictionary', RT_DICT, 'name,element')
    var rtHave = {}
    var rtCol = {}
    var rtVerified = rtTables !== null && rtFields !== null
    if (rtVerified) {
        for (var rt1 = 0; rt1 < rtTables.length; rt1++) {
            rtHave[rtVal(rtTables[rt1].name)] = true
        }
        for (var rt2 = 0; rt2 < rtFields.length; rt2++) {
            var rtPair = rtVal(rtFields[rt2].name) + '.'
            rtCol[rtPair + rtVal(rtFields[rt2].element)] = true
        }
    }

    // every table and field a read needs was confirmed on this run
    function rtOk(path, pairs) {
        if (!rtVerified || !rtHave[path]) {
            return false
        }
        for (var i = 0; i < pairs.length; i++) {
            var tbl = pairs[i].split('.')[0]
            if (!rtHave[tbl] || !rtCol[pairs[i]]) {
                return false
            }
        }
        return true
    }

    // the id of a role, from the reference on a grant row that names it
    function rtRoleRef(roleName) {
        var ok = rtOk('sys_user_has_role', ['sys_user_has_role.role',
            'sys_user_has_role.state', 'sys_user_role.name'])
        if (!ok) {
            return { rows: null, id: '' }
        }
        var rows = checkRead('sys_user_has_role',
            'role.name=' + roleName + '^state=active', 'role')
        var ids = rows === null ? [] : rtIds(rows, 'role')
        return { rows: rows, id: ids.length === 1 ? ids[0] : '' }
    }

    var rtAdmin = rtRoleRef('admin').id
    var rtSecRef = rtRoleRef('security_admin')
    var rtSec = rtSecRef.id
    // nobody holds security_admin: one ACL role row that names it
    if (!rtSec && rtSecRef.rows !== null && rtSecRef.rows.length === 0
        && rtOk('sys_security_acl_role',
            ['sys_security_acl_role.sys_user_role', 'sys_user_role.name'])) {
        if (!unfiltered.hasOwnProperty('sys_security_acl_role')) {
            unfiltered.sys_security_acl_role = true
            var rtUc = table('sys_security_acl_role',
                { sysparm_fields: 'sys_id', sysparm_limit: '1' }, true, true)
            unfilteredTotal.sys_security_acl_role = rtUc.error
                ? null : rtUc.total
        }
        var rtFb = table('sys_security_acl_role', {
            sysparm_query: 'sys_user_role.name=security_admin',
            sysparm_fields: 'sys_user_role',
            sysparm_limit: '1'
        }, true, true)
        // a predicate that matched the whole table names no role
        var rtFbAll = unfilteredTotal.sys_security_acl_role
        var rtFbWhole = typeof rtFb.total === 'number'
            && typeof rtFbAll === 'number'
            && rtFbAll > 0 && rtFb.total >= rtFbAll
        if (!rtFb.error && typeof rtFb.total === 'number' && !rtFbWhole) {
            var rtFbIds = rtIds(listOf(rtFb.result), 'sys_user_role')
            rtSec = rtFbIds.length === 1 ? rtFbIds[0] : ''
        }
    }

    var RT_NAME = 'nameIN' + RT_T.join(',')
    for (var rt3 = 0; rt3 < RT_T.length; rt3++) {
        RT_NAME += '^ORnameSTARTSWITH' + RT_T[rt3] + '.'
    }
    // the origin fields with the record's creator (one input of the
    // origin rule; the app declares the same list on a connection)
    var RT_ORIGIN = ORIGIN + ',sys_created_by'
    var RT_ACL_F = 'sys_id,name,operation,operation.name,type,type.name,'
    RT_ACL_F += 'advanced,'
    if (rtCol['sys_security_acl.decision_type']) {
        RT_ACL_F += 'decision_type,'
    }
    if (rtCol['sys_security_acl.security_attribute']) {
        RT_ACL_F += 'security_attribute,'
    }
    RT_ACL_F += RT_ORIGIN
    var rtAcls = null
    if (rtOk('sys_security_acl', ['sys_security_acl.active',
        'sys_security_acl.name', 'sys_security_acl.operation'])) {
        rtAcls = checkRead('sys_security_acl',
            'active=true^' + RT_NAME, RT_ACL_F)
    }
    // which of them carry a condition: ids only, never the condition
    if (rtOk('sys_security_acl', ['sys_security_acl.active',
        'sys_security_acl.name', 'sys_security_acl.condition'])) {
        checkRead('sys_security_acl',
            'active=true^' + RT_NAME + '^conditionISNOTEMPTY', 'sys_id')
    }
    // which of them have a script that can never grant: four reads of
    // ids only, the script in the predicate. No script text is read.
    // The spellings and the control value are the app's
    // (lib/routes-to-admin/read-set.js): the app classifies from the ids.
    var RT_SCRIPT = ['sys_security_acl.active', 'sys_security_acl.name',
        'sys_security_acl.advanced', 'sys_security_acl.script']
    if (rtOk('sys_security_acl', RT_SCRIPT)) {
        checkRead('sys_security_acl', 'active=true^' + RT_NAME
            + '^advanced=true^scriptINanswer = false;,answer=false;,'
            + 'answer = false,answer=false', 'sys_id')
        checkRead('sys_security_acl', 'active=true^' + RT_NAME
            + '^advanced=true^scriptISNOTEMPTY', 'sys_id')
        checkRead('sys_security_acl', 'active=true^' + RT_NAME
            + '^advanced=true^scriptISEMPTY', 'sys_id')
    }
    if (rtOk('sys_security_acl', ['sys_security_acl.active',
        'sys_security_acl.name', 'sys_security_acl.script'])) {
        checkRead('sys_security_acl', 'active=true^' + RT_NAME
            + '^scriptINnowisor-control-'
            + '9f4c2e7a1b6d4083a5e2c7f09b3d6e18', 'sys_id')
    }
    var rtContains = null
    if (rtOk('sys_user_role_contains', ['sys_user_role_contains.role',
        'sys_user_role_contains.contains'])) {
        rtContains = checkRead('sys_user_role_contains', '',
            'role,contains')
        // a short read decides no target (the app's rule)
        if (rtContains !== null && rtContains.length < checkTotal) {
            rtContains = null
        }
    }

    // the create and write ACLs, by the operation's name
    var rtCw = []
    for (var rt4 = 0; rtAcls !== null && rt4 < rtAcls.length; rt4++) {
        var rtOp = rtVal(rtAcls[rt4]['operation.name'])
        var rtOn = rtTableOf(rtVal(rtAcls[rt4].name))
        if ((rtOp === 'create' || rtOp === 'write') && rtOn) {
            rtCw.push(rtAcls[rt4])
        }
    }
    var rtRoleRows = null
    var rtAclIds = rtIds(rtCw, 'sys_id')
    if (rtAclIds.length && rtOk('sys_security_acl_role',
        ['sys_security_acl_role.sys_security_acl',
            'sys_security_acl_role.sys_user_role'])) {
        rtRoleRows = rtChunked('sys_security_acl_role',
            'sys_security_aclIN', rtAclIds, '',
            'sys_security_acl,sys_user_role')
    }
    var rtRoles = rtRoleRows === null ? [] : rtRoleRows
    var rtNamed = rtIds(rtRoles, 'sys_user_role')
    if (rtNamed.length && rtOk('sys_user_role', ['sys_user_role.name'])) {
        rtChunked('sys_user_role', 'sys_idIN', rtNamed, '', 'sys_id,name')
    }

    // the roles an allow create/write ACL on sys_user_has_role names,
    // admin and security_admin left out: read, never listed
    var rtAllow = {}
    for (var rt5 = 0; rt5 < rtCw.length; rt5++) {
        var rtDeny = rtVal(rtCw[rt5].decision_type).indexOf('deny') === 0
        var rtPrimary = rtTableOf(rtVal(rtCw[rt5].name)) === RT_T[0]
        if (rtPrimary && !rtDeny) {
            rtAllow[rtVal(rtCw[rt5].sys_id)] = true
        }
    }
    var rtDelegRows = []
    for (var rt6 = 0; rt6 < rtRoles.length; rt6++) {
        if (rtAllow[rtVal(rtRoles[rt6].sys_security_acl)]) {
            rtDelegRows.push(rtRoles[rt6])
        }
    }
    var rtDelegAll = rtIds(rtDelegRows, 'sys_user_role')
    var rtDeleg = []
    for (var rt7 = 0; rt7 < rtDelegAll.length; rt7++) {
        if (rtDelegAll[rt7] !== rtAdmin && rtDelegAll[rt7] !== rtSec) {
            rtDeleg.push(rtDelegAll[rt7])
        }
    }

    // the holders: active users only, on both reads
    var RT_HOLD = ['sys_user_has_role.role', 'sys_user_has_role.state',
        'sys_user_has_role.user', 'sys_user.active']
    var RT_ACTIVE = '^state=active^user.active=true'
    if (rtAdmin && rtOk('sys_user_has_role', RT_HOLD)) {
        checkRead('sys_user_has_role', 'role=' + rtAdmin + RT_ACTIVE,
            'user,role')
    }
    if (rtDeleg.length && rtOk('sys_user_has_role', RT_HOLD)) {
        rtChunked('sys_user_has_role', 'roleIN', rtDeleg, RT_ACTIVE,
            'user,user.user_name,role,inherited')
    }
    var rtGroups = null
    if (rtAdmin && rtOk('sys_group_has_role', ['sys_group_has_role.role'])) {
        rtGroups = checkRead('sys_group_has_role', 'role=' + rtAdmin,
            'group,role')
        if (rtGroups !== null && rtGroups.length < checkTotal) {
            rtGroups = null
        }
    }
    // the groups that hold security_admin: read, and decides no target
    if (rtSec && rtOk('sys_group_has_role', ['sys_group_has_role.role'])) {
        checkRead('sys_group_has_role', 'role=' + rtSec, 'group,role')
    }

    // the tables that are targets on this instance
    var rtLive = {}
    rtLive[RT_T[0]] = true
    if (rtAdmin && rtGroups !== null && rtGroups.length > 0) {
        rtLive.sys_group_has_role = true
        rtLive.sys_user_grmember = true
    }
    for (var rt8 = 0; rtAdmin && rtContains !== null
        && rt8 < rtContains.length; rt8++) {
        if (rtVal(rtContains[rt8].contains) === rtAdmin) {
            rtLive.sys_user_role_contains = true
        }
    }
    var RT_OP_F = 'sys_id,name,http_method,requires_acl_authorization,'
    RT_OP_F += 'web_service_definition,web_service_definition.name,'
    RT_OP_F += RT_ORIGIN
    var rtIncRows = []
    for (var rt9 = 0; rt9 < RT_T.length; rt9++) {
        if (!rtLive[RT_T[rt9]]) {
            continue
        }
        if (rtOk('sys_script_include', ['sys_script_include.client_callable',
            'sys_script_include.active', 'sys_script_include.script'])) {
            var rtInc = checkRead('sys_script_include',
                'client_callable=true^active=true^scriptLIKE' + RT_T[rt9],
                'sys_id,name,api_name,' + RT_ORIGIN)
            if (rtInc !== null) {
                rtIncRows = rtIncRows.concat(rtInc)
            }
            // the ids whose script names the table as a whole string
            // (the name closed by a quote): a longer table name is not it
            checkRead('sys_script_include',
                'client_callable=true^active=true^scriptLIKE' + RT_T[rt9]
                + "'^ORscriptLIKE" + RT_T[rt9] + '"', 'sys_id')
        }
        if (rtOk('sys_ws_operation', ['sys_ws_operation.active',
            'sys_ws_operation.operation_script'])) {
            checkRead('sys_ws_operation',
                'active=true^operation_scriptLIKE' + RT_T[rt9], RT_OP_F)
            checkRead('sys_ws_operation',
                'active=true^operation_scriptLIKE' + RT_T[rt9]
                + "'^ORoperation_scriptLIKE" + RT_T[rt9] + '"', 'sys_id')
        }
    }

    // which creators of the global-package ACLs and script includes read
    // above are users on this instance: the user name and nothing else.
    // A name that carries a query delimiter is never placed in a query.
    var rtMade = rtCw.concat(rtIncRows)
    var rtBy = {}
    var rtNames = []
    for (var rt10 = 0; rt10 < rtMade.length; rt10++) {
        var rtWho = rtVal(rtMade[rt10].sys_created_by)
        rtWho = rtWho.replace(/^\s+|\s+$/g, '')
        if (rtVal(rtMade[rt10].sys_package) === 'global' && rtWho
            && /^[^^,=]+$/.test(rtWho) && !rtBy[':' + rtWho]) {
            rtBy[':' + rtWho] = true
            rtNames.push(rtWho)
        }
    }
    rtNames.sort()
    if (rtNames.length && rtOk('sys_user', ['sys_user.user_name'])) {
        rtChunked('sys_user', 'user_nameIN', rtNames,
            '^user_nameISNOTEMPTY', 'user_name')
    }

    // --- The transaction log (pack 1.4.6) ----------------------------------
    // PRIV-002's reads, one per web-service-only admin the collector found,
    // last: the largest single query (414,980 ms for one on an instance) stops
    // nothing else at the time cap. ON: made under the cap rule, as every
    // read. OFF: recorded as not read.
    section('transaction_log')
    for (var wx = 0; wx < wsaUsers.length; wx++) {
        var txParams = {
            sysparm_query: 'sys_created_by=' + wsaUsers[wx]
                + '^sys_created_on>=' + since90,
            sysparm_fields: 'sys_id,sys_created_by,sys_created_on',
            sysparm_limit: '1'
        }
        if (READ_TRANSACTION_LOG) {
            table('syslog_transaction', txParams, true)
        } else {
            switchedOff('syslog_transaction', txParams)
        }
    }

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
