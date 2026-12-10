package com.appcontrol.pro

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SmokeUnitTest {
    @Test
    fun jsonEnvelopeContractIsValid() {
        val sample = JSONObject("""{"ok":true,"data":{"core":"0.1.0"},"error":null}""")
        assertTrue(sample.getBoolean("ok"))
        assertEquals("0.1.0", sample.getJSONObject("data").getString("core"))
    }
}
