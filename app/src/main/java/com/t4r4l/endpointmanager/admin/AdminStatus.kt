package com.t4r4l.endpointmanager.admin

data class AdminStatus(
    val administratorActive: Boolean,
    val deviceOwner: Boolean,
    val profileOwner: Boolean,
    val declaredAdminPolicies: List<String>,
    val diagnostics: List<String>,
)
