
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
