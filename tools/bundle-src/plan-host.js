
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
