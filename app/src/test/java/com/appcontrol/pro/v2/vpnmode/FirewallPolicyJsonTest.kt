package com.appcontrol.pro.v2.vpnmode

import com.appcontrol.pro.v2.feeds.IpMath
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Browser/domain threat-protection policy building blocks
 * (v2.1.1, Jit 23:26/23:28): the Rust destination policy carries
 * threat-list domains/IPs/CIDRs for blocking in BOTH VPN modes,
 * user allow always rides along (allow wins in the engine), and
 * CIDR containment decides IP-range blocks.
 */
class FirewallPolicyJsonTest {

    @Test
    fun policyJsonCarriesBlockAndAllowSets() {
        val json = JSONObject(
            FirewallPolicyProvider.buildPolicyJson(
                enforce = true,
                blockDomains = listOf("evil.example", "evil.example", "phish.example"),
                blockIps = listOf("185.220.101.0/24", "1.2.3.4"),
                allowDomains = listOf("bank.example"),
                allowIps = emptyList(),
                userBlockDomains = listOf("ads.example"),
                userBlockIps = emptyList(),
            ),
        )
        assertTrue(json.getBoolean("enforce"))
        val blockDomains = json.getJSONArray("blockDomains")
        assertEquals(2, blockDomains.length()) // de-duplicated
        assertEquals("evil.example", blockDomains.getString(0))
        assertEquals("phish.example", blockDomains.getString(1))
        assertEquals(2, json.getJSONArray("blockIps").length())
        assertEquals("bank.example", json.getJSONArray("allowDomains").getString(0))
        assertEquals("ads.example", json.getJSONArray("userBlockDomains").getString(0))
    }

    @Test
    fun monitorOnlyPolicyKeepsEnforceOff() {
        val json = JSONObject(
            FirewallPolicyProvider.buildPolicyJson(
                enforce = false,
                blockDomains = listOf("evil.example"),
                blockIps = emptyList(),
                allowDomains = emptyList(),
                allowIps = emptyList(),
                userBlockDomains = emptyList(),
                userBlockIps = emptyList(),
            ),
        )
        assertFalse(json.getBoolean("enforce"))
        assertEquals(1, json.getJSONArray("blockDomains").length())
    }

    @Test
    fun policyJsonCarriesFlaggedCountries() {
        // Jit, 9 Dec 2026: flagged countries ride the packet-time
        // policy so Review traffic blocks until decided.
        val json = JSONObject(
            FirewallPolicyProvider.buildPolicyJson(
                enforce = true,
                blockDomains = emptyList(),
                blockIps = emptyList(),
                allowDomains = emptyList(),
                allowIps = emptyList(),
                userBlockDomains = emptyList(),
                userBlockIps = emptyList(),
                flaggedCountries = listOf("ru", "CN", "ru"),
            ),
        )
        val flagged = json.getJSONArray("flaggedCountries")
        assertEquals(2, flagged.length()) // de-duplicated
        assertEquals("RU", flagged.getString(0)) // uppercased
        assertEquals("CN", flagged.getString(1))
        // Default: no flagged countries.
        val plain = JSONObject(
            FirewallPolicyProvider.buildPolicyJson(
                enforce = true,
                blockDomains = emptyList(),
                blockIps = emptyList(),
                allowDomains = emptyList(),
                allowIps = emptyList(),
                userBlockDomains = emptyList(),
                userBlockIps = emptyList(),
            ),
        )
        assertEquals(0, plain.getJSONArray("flaggedCountries").length())
    }

    @Test
    fun policyJsonCarriesAppCountryAllows() {
        // Jit, 9 Dec 2026: Always Allow on a blocked-country
        // connection creates a per-app exception (uid +
        // country), never a global unblock.
        val json = JSONObject(
            FirewallPolicyProvider.buildPolicyJson(
                enforce = true,
                blockDomains = emptyList(),
                blockIps = emptyList(),
                allowDomains = emptyList(),
                allowIps = emptyList(),
                userBlockDomains = emptyList(),
                userBlockIps = emptyList(),
                flaggedCountries = listOf("CN"),
                appCountryAllows = listOf(10234 to "cn", 10234 to "CN", 10555 to "RU"),
            ),
        )
        val allows = json.getJSONArray("appCountryAllows")
        assertEquals(2, allows.length()) // de-duplicated
        assertEquals(10234, allows.getJSONObject(0).getInt("uid"))
        assertEquals("CN", allows.getJSONObject(0).getString("country"))
        assertEquals(10555, allows.getJSONObject(1).getInt("uid"))
        assertEquals("RU", allows.getJSONObject(1).getString("country"))
        // Default: no exceptions.
        val plain = JSONObject(
            FirewallPolicyProvider.buildPolicyJson(
                enforce = true,
                blockDomains = emptyList(),
                blockIps = emptyList(),
                allowDomains = emptyList(),
                allowIps = emptyList(),
                userBlockDomains = emptyList(),
                userBlockIps = emptyList(),
            ),
        )
        assertEquals(0, plain.getJSONArray("appCountryAllows").length())
    }

    @Test
    fun cidrContainsDecidesIpRangeBlocks() {
        val range = IpMath.parseCidr("185.220.101.0/24")
        assertTrue(range != null)
        val inside = IpMath.parseIpv4("185.220.101.4")!!
        val outside = IpMath.parseIpv4("185.220.102.4")!!
        assertTrue(range!!.contains(inside))
        assertFalse(range.contains(outside))
    }

    @Test
    fun hostChainCoversSubdomainsForDomainBlocks() {
        // A listed parent domain must also catch its subdomains.
        val chain = IpMath.hostChain("login.evil.example")
        assertTrue(chain.contains("evil.example"))
        assertTrue(chain.contains("login.evil.example"))
    }
}
