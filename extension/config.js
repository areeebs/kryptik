/* KRYPTIK Quick Check settings. Edit this file, nothing else needs to change. */
(function (G) {
  G.KRYPTIK_CONFIG = {
    // Free checks per day per browser profile. Counted in extension storage, so a determined
    // user can reset it. See NOTES.md before relying on it for money.
    dailyFreeChecks: 10,
    // Where the "Upgrade" button on the limit screen points. Empty by default: with no URL the
    // limit screen only says the limit resets tomorrow and shows no button.
    // Set it to your own payment or licence page once you have one (for example a Stripe Payment Link).
    upgradeUrl: "",
    // Full KRYPTIK lookup page. The checked value is appended after the slash.
    lookupBase: "https://areeebs.github.io/kryptik/#/lookup/",
    netintelUrl: "https://areeebs.github.io/kryptik/data/netintel.json"
  };
})(typeof self !== "undefined" ? self : globalThis);
