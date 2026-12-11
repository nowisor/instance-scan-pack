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

