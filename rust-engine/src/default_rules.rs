/// Built-in default rules used when `init_engine` or `reload_rules`
/// is invoked with `NULL` or an empty `rules_path`.
pub const DEFAULT_RULES: &str = r#"
! Title: hybrid-adblocker Built-in Default Ruleset
! Supports EasyList network rules, exception rules, hosts entries, and cosmetic rules.

! --- Ad Networks ---
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||adnxs.com^
||taboola.com^
||outbrain.com^
||criteo.com^
||pubmatic.com^
||rubiconproject.com^
||openx.net^
||advertising.com^
||adform.net^
||amazon-adsystem.com^

! --- Trackers & Telemetry ---
||google-analytics.com^
||googletagmanager.com^
||scorecardresearch.com^
||hotjar.com^
||mixpanel.com^
||segment.io^
||fullstory.com^
||mouseflow.com^
||crazyegg.com^

! --- Popunders & Malicious Ad Redirects ---
||popads.net^$popup
||popcash.net^$popup
||propellerads.com^$popup
||adcash.com^$popup
||exoclick.com^$popup
||juicyads.com^$popup
||onclickads.net^$popup
/popunder.js
/adserver/
/pagead/js/adsbygoogle.js

! --- Hosts Format Entries ---
0.0.0.0 ads.example.com
0.0.0.0 tracker.example.com
127.0.0.1 popunder.example.com
0.0.0.0 metrics.adnetwork.test

! --- Exception / Allowlist Rules ---
@@||allowed.doubleclick.net^
@@||safe.ads.example.com^
@@||github.com^
@@||cloudflare.com^

! --- Cosmetic Hiding Rules ---
##.ad-banner
##.ad-overlay
###ad-overlay
###popup-download-mask
##.sponsored-download-overlay
example.com##.fake-download-btn

! --- YouTube Player Overlay Cosmetic Exceptions (prevent audio-only unskippable ads) ---
#@#.ytp-ad-player-overlay
#@#.ytp-ad-module
youtube.com#@#.ytp-ad-player-overlay
youtube.com#@#.ytp-ad-module
"#;
