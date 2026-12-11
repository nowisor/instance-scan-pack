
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
