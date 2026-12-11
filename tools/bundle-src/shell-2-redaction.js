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

