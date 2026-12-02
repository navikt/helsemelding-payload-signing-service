package no.nav.helsemelding.payloadsigning.configuration

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.shouldBe

class ConfigurationLookupSpec : StringSpec({
    "lookup prefers a present property, including an empty one, to environment and default" {
        fun lookup(property: String?, environment: String?, default: String?) =
            getEnvVar("TEST_SETTING", default, { property }, { environment })

        lookup("property", "environment", "default") shouldBe "property"
        lookup("", "environment", "default") shouldBe ""
        lookup(null, "environment", "default") shouldBe "environment"
        lookup(null, "", "default") shouldBe ""
        lookup(null, "environment", null) shouldBe "environment"
        lookup(null, null, "default") shouldBe "default"
        shouldThrow<RuntimeException> { lookup(null, null, null) }.message shouldBe
            """Environment: Missing required variable "TEST_SETTING""""
    }
})
