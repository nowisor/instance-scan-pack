    function isGraceful(err) {
        if (!err) {
            return false
        }
        var c = err.code
        return c === 'INSUFFICIENT_PERMISSIONS' || c === 'SN_API_ERROR:404'
    }
