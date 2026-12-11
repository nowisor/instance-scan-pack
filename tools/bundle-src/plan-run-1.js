
    // --- The reads (the plan: tools/bundle-src/read-plan.json) -----------------
    // In the plan's order: the tenant reading, as a connected scan reads it
    // (R-VER-7); the collector's reads; the check reads; the capabilities
    // probe; the AI surface; Security Center; the routes to admin; and last
    // the transaction-log reads, so the time cap stops nothing else.
    planRunThrough(PLAN, planHost, planState, 'transaction_log')
