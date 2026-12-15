package no.nav.helsemelding.payloadsigning.verify.util

import kotlinx.datetime.TimeZone
import java.util.Date
import kotlin.time.Instant

internal val OSLO_TIME_ZONE = TimeZone.of("Europe/Oslo")

internal fun Date.toKotlinInstant(): Instant = Instant.fromEpochMilliseconds(time)

internal fun Instant.toJavaDate(): Date = Date(toEpochMilliseconds())

internal fun Instant.atMillisecondPrecision(): Instant = Instant.fromEpochMilliseconds(toEpochMilliseconds())
