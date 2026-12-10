package com.appcontrol.pro.v2.vpnmode

import android.content.Context

/**
 * Banking/finance app detection (v2.1.1).
 *
 * Detection uses the known Indian banking/UPI package list
 * ([KNOWN_PACKAGES]); Android has no finance app category, so unknown
 * packages are never guessed at.
 *
 * Detection only ever SUGGESTS a VPN bypass — Jit confirms per app,
 * never silent (banking compatibility steer, 7 Dec 2026 23:28).
 */
object BankingApps {

    /** Well-known Indian banking / UPI / wallet packages. */
    val KNOWN_PACKAGES: Set<String> = setOf(
        // UPI apps
        "com.google.android.apps.nbu.paisa.user", // Google Pay
        "com.phonepe.app", // PhonePe
        "net.one97.paytm", // Paytm
        "in.amazon.mShop.android.shopping", // Amazon (Amazon Pay inside)
        "com.dreamplug.androidapp", // CRED
        "in.org.npci.upiapp", // BHIM
        "com.whatsapp", // WhatsApp Pay rides inside WhatsApp — excluded below
        // Banks
        "com.sbi.lotusintouch", // SBI YONO
        "com.sbi.SBIFreedomPlus", // SBI Freedom+
        "com.hdfcbank.payzapp", // HDFC PayZapp
        "com.hdfcbank.hdfcbank", // HDFC MobileBanking (legacy)
        "com.hdfcbank.android.now", // HDFC Bank (current)
        "com.csam.icici.bank.imobile", // ICICI iMobile
        "com.icicibank.pockets", // ICICI Pockets
        "com.axis.mobile", // Axis Mobile
        "com.axisbank.mobile", // Axis (newer)
        "com.msf.kbank.mobile", // Kotak
        "com.kotak811mobilebankingapp.instantsavingsupiscanandpayrecharge", // Kotak 811
        "com.bob.bobworld", // Bank of Baroda
        "com.Version1", // PNB ONE (verified real package, 8 Dec 2026)
        "com.canarabank.mobility", // Canara
        "com.unionbank.ecommerce.mobilebanking", // Union Bank
        "com.bankofindia.mobilebanking", // Bank of India
        "com.indianbank.indpay", // Indian Bank IndPay
        "com.idfcfirstbank.optimus", // IDFC FIRST
        "com.yesbank", // YES Bank
        "com.federalbank.lotza", // Federal Bank
        "com.rblbank.mobank", // RBL
        "com.indusind.mobilebanking", // IndusInd
        "com.bandhanbank.retail", // Bandhan
        "com.aubank.mobilebanking", // AU Small Finance
        "com.airtel.in.thanks", // Airtel Thanks (Airtel Payments Bank)
        "com.jio.myjio", // MyJio (Jio Payments Bank)
        "com.paytmbank", // Paytm Payments Bank (legacy)
        // Brokers / investments
        "com.zerodha.kite3", // Zerodha Kite
        "com.nextbillion.groww", // Groww (verified real package, 8 Dec 2026)
        "com.upstox.pro", // Upstox
        "in.angelbroking.angelbroking", // Angel One
        "com.mstock", // m.Stock
        "com.dhan.live", // Dhan
        // Wallets / finance utilities
        "com.mobikwik_new", // MobiKwik
        "com.freecharge.android", // Freecharge
        "com.myairtelapp", // Airtel (legacy)
        "com.slice.android", // slice
        "com.juspay.hyperpay", // Juspay (payments infra)
    )

    /** Packages never treated as banking despite appearing above. */
    private val EXCLUDED: Set<String> = setOf("com.whatsapp")

    /** True when [packageName] is a known banking/UPI package. Pure. */
    fun isKnownBankingPackage(packageName: String): Boolean =
        packageName in KNOWN_PACKAGES && packageName !in EXCLUDED

    /** True when [packageName] is a known banking/finance app. */
    fun isBankingApp(context: Context, packageName: String): Boolean =
        isKnownBankingPackage(packageName)

    /**
     * Installed banking/finance apps that are NOT yet bypassed —
     * candidates for the "suggest bypass" list. Pure; unit-tested.
     */
    fun suggestBypassCandidates(
        installed: List<String>,
        alreadyBypassed: Set<String>,
    ): List<String> = installed
        .filter { pkg -> isKnownBankingPackage(pkg) && pkg !in alreadyBypassed }
        .distinct()
        .sorted()
}
