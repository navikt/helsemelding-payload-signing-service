package no.nav.helsemelding.payloadsigning.configuration

internal fun getEnvVar(name: String, default: String? = null): String =
    getEnvVar(name, default, System::getProperty, System::getenv)

internal fun getEnvVar(
    name: String,
    default: String?,
    systemProperty: (String) -> String?,
    environmentVariable: (String) -> String?
): String =
    systemProperty(name) ?: environmentVariable(name) ?: default
        ?: throw RuntimeException("Environment: Missing required variable \"$name\"")
