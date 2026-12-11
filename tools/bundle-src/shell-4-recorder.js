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

