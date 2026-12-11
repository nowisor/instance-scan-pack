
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
