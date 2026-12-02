package no.nav.helsemelding.payloadsigning

import arrow.core.memoize
import com.sksamuel.hoplite.ConfigLoader
import com.sksamuel.hoplite.ExperimentalHoplite
import com.sksamuel.hoplite.addResourceSource
import no.nav.helsemelding.payloadsigning.config.Config
import no.nav.helsemelding.payloadsigning.configuration.getEnvVar

@OptIn(ExperimentalHoplite::class)
val config: () -> Config = {
    ConfigLoader.builder()
        .addResourceSource("/application-personal.conf", optional = true)
        .addResourceSource("/application.conf")
        .addResourceSource(caListResourceForCluster())
        .addResourceSource(configurationFileResolver())
        .withExplicitSealedTypes()
        .build()
        .loadConfigOrThrow<Config>()
}
    .memoize()

private fun configurationFileResolver() = when (getEnvVar("NAIS_CLUSTER_NAME", "local")) {
    "prod-gcp" -> "/application_prod.conf"
    "dev-gcp" -> "/application_dev.conf"
    else -> "/application_local.conf"
}

private fun caListResourceForCluster() = when (getEnvVar("NAIS_CLUSTER_NAME", "local")) {
    "prod-gcp" -> "/ca_list_prod.conf"
    "dev-gcp" -> "/ca_list_dev.conf"
    else -> "/ca_list_local.conf"
}
