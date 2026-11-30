// Cloudflare Workers forwarding proxy — path-embedded scheme.
//
// Target URLs are embedded directly in the proxy's path instead of a query
// param: https://proxy.dev/https://example.com/page?x=1
// (Old bookmarks using ?url=... still work as a fallback.)
//
// Why: putting the real URL in the *path* preserves real directory
// structure, so the browser's native relative-URL resolution — used by ES
// module imports, webpack/rollup chunk loading, CSS url()/@import, etc. —
// resolves correctly on its own. None of that is reachable by rewriting
// HTML or by JS interception, since it happens inside already-fetched JS/CSS
// files we never parse. A query-string scheme collapses everything to the
// proxy's root path, so any such relative reference breaks.
//
// Root-relative references (a raw "/api/x") still can't be fixed by path
// structure alone — a leading "/" always resolves against the *origin*,
// discarding any path prefix, by spec. Click/submit/fetch/XHR are handled by
// injected JS. Direct `location.href = '/x'` or `location.assign('/x')`
// calls made by page JS can't be — you can't intercept assignment to
// `window.location` from a page script (redefining it throws in modern
// browsers).
//
// Every request that reaches the Worker without a properly embedded target
// is corrected server-side using the request's Referer header (see below) —
// this is the primary fix and works immediately, on the very first request.
// A Service Worker is also registered as a backstop for cases where a
// Referer isn't sent (stripped by a privacy setting, etc).
//
// Hardening notes:
// - The real request method/body/relevant headers are forwarded upstream
//   (previously every upstream fetch was an implicit GET, silently
//   dropping POST bodies from proxied fetch/XHR calls).
// - Relative URLs are resolved against upstream.url (the FINAL URL after
//   any redirects), not the originally-requested one, so a target that
//   redirects elsewhere doesn't break every relative link on the result.
// - A self-referential target (proxying the relay's own origin) is refused
//   to avoid recursive self-fetches.
// - WebSocket connections are bridged (see handleWebSocketUpgrade and the
//   client-side WebSocket override below) — browser <-> Worker <-> real
//   target, including converting the handshake's Origin header to the real
//   target's own origin, since many WS servers reject a mismatched one.
// - Every regex inside the injected-script template below is DOUBLE-escaped
//   (\\/ etc.): the template literal consumes one level of backslashes, so
//   single-escaped regexes arrive at the browser corrupted (\\/ck\\/a$ //
//   collapsing to a line comment, killing the whole injected script).
//
// v0.12 changes:
// - The IP widget is toggle-only: it stays hidden until the header's IP
//   button is pressed, is never fetched or shown automatically, and every
//   fresh page load starts from off again (no persistence, by design).
// - Mobile pass: 16px form inputs (stops iOS focus-zoom), safe-area padding,
//   larger tap targets, wrap-tolerant header, no keyboard pop-up on load.
// - Speed pass: non-blocking web fonts, no automatic /__relay_ip round trip
//   on the homepage, 304 revalidation for the Service Worker script,
//   memoized homepage HTML, and the SW sends the relay's own pages straight
//   to the network without waking the worker.
//
// v0.13 changes (stability-first pass; no feature changes):
// - Rewritten search-data payloads no longer inherit stale
//   Content-Encoding / Content-Length headers — .text() had already decoded
//   the body, so claiming gzip could make the browser fail the response.
// - A 3xx whose Location the relay cannot safely wrap (custom scheme,
//   unparseable value) has the header dropped, so the browser renders the
//   body instead of silently escaping the relay.
// - Static-asset caching respects explicit upstream directives
//   (no-store / no-cache / private / a real max-age) instead of
//   blanket-overriding them with a 24 h browser cache.
// - Referrer-Policy is dropped from non-HTML passthrough: on a CSS file it
//   strips the Referer from that file's own subrequests, which is exactly
//   what the server-side escape recovery depends on.
// - cache.put failures (e.g. a Vary: * response) are swallowed instead of
//   surfacing as unhandled rejections; a malformed form POST to /login or
//   /cookies redirects back instead of throwing a Cloudflare 1101; and the
//   whole fetch handler is wrapped so an unexpected error renders the
//   relay's own error page.
// - resolveAndProxy() refuses to re-wrap an already-proxied URL
//   (defensive; keeps the injected <base> safe from double-wrapping).
// - Client: fetch(Request, init) merges init like the spec (previously a
//   body/method conflict threw TypeError); GET forms with a target
//   attribute now open in the requested target; and the idle stale-link
//   sweep runs only in debug mode — it was pure diagnostics, costing
//   main-thread time on every page load.
//
// UNRELEASED changes (on top of v0.13; version number not bumped yet):
// Stability
// - Upstream response headers that would act on the RELAY'S origin are now
//   stripped from every passthrough: Strict-Transport-Security (could pin
//   the relay's whole parent domain), Clear-Site-Data (could wipe the relay's
//   cookie jar and storage), Content-Security-Policy / X-Frame-Options (break
//   workers and framed documents), Link (raw preload URLs bypass the relay),
//   Report-To / NEL / Alt-Svc / Expect-CT / Public-Key-Pins.
// - upstream.url is captured BEFORE any header re-wrap. Re-wrapping a
//   Response (which every site sending Referrer-Policy triggered) used to
//   blank .url, silently losing the final-URL <base> and redirect handling
//   whenever the cookie jar was off.
// - Null-body statuses (204 / 205 / 304) that carry a text/html type are no
//   longer pushed through HTMLRewriter (a Response constructor TypeError ->
//   relay 500 page instead of the real 304).
// - Range requests no longer hit the edge cache (a cached full 200 could be
//   returned for a Range request, breaking media seeking and big downloads),
//   and a throwing cache.match is treated as a miss.
// - Upstream retry only for GET/HEAD (a bodyless POST could be sent twice);
//   a timed-out target is not retried and reports a readable timeout.
// - WebSocket bridge: invalid close codes (1005/1006/...) made close() throw
//   and left the other half-open forever; they are now mapped to valid ones.
//   Self-reference check also compares host, not just origin.
// - <meta http-equiv="Content-Security-Policy"> is removed: once everything is
//   served from the relay's origin, a site's meta CSP blocks its own scripts.
// - More client-identifying / loop headers are not forwarded upstream
//   (True-Client-IP, X-Real-IP, Forwarded, Via, CDN-Loop, cf-geo headers).
// Speed
// - The injected client script is no longer inlined in every HTML page. It is
//   served once from /__relay_inject.js?v=<hash> with a one-year immutable
//   cache (the page only carries a tiny config script + a <script src>), and
//   it also survives sites with a meta CSP that forbids inline scripts.
// Settings page + per-site browsing mode
// - New /settings page, reached from the "Settings" button on the homepage. It
//   now holds everything that used to sit in the homepage header: light/dark
//   theme, the debug bar, the IP check, the cookie jar, log out - and the
//   browsing mode.
// - Every site opens in ORIGINAL mode (the target embedded in the path) unless
//   it was switched. Real-path mode is chosen per site in Settings and
//   remembered in an HttpOnly cookie (__relay_rp) on the relay's origin, so the
//   Worker still needs no storage. The old hard-coded REAL_PATH_HOSTS list is
//   gone; its sites (poki.com, github.com, ...) are one-tap suggestions.
// - The debug panel has a "Mode" button that opens Settings for the current
//   site; switching modes also clears the stale real-path context cookie.
// Gaming sites (Poki, PlayHop and similar; see GAME_MODE below)
// - Ad / analytics hosts are refused (403, so the SDK's own ad-blocker path
//   runs) when the page or the target is a game portal.
// - Game assets (.wasm, .data, .unityweb, .pck, audio, 3D formats...) are
//   edge-cached and long-cached in the browser even though they are fetched
//   with fetch()/XHR; .wasm is served as application/wasm so
//   WebAssembly.instantiateStreaming works.
// - Client: Worker / SharedWorker URLs and navigator.sendBeacon go through the
//   relay, document.referrer shows the real referring URL, and the red
//   "relay" debug button no longer covers the game (debug mode still shows it).

const SW_PATH = '/__proxy_sw.js';
const INJECT_PATH = '/__relay_inject.js';
const SETTINGS_PATH = '/settings';
const ORBIT_TOUCH_ICON_PNG = 'iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAIAAACyr5FlAAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAABeDSURBVHhe7Z17XBbF+sAFPCICSiggiWIqYBJmeM0bGnnlVGQHNCM0OeK11FJ+p7BPHihLrfykkmCf8JKlJxE9R6z0oxYqZuQVb4mZ4N0Q8BbKdX6f3dndd/bZ2X33fbnt+zrfP/Rld/aZeZ555pmZ3ZndJk0YDAbDWDjAAwwGg/HQwiIig1ELWANiMBiGgQUkBoPBYFgE6zgYDAaDwWA0JmwswmAwGAwGwwQbGTAYDAaDYTW16UZrcy2DwWAwGAwGQx9szMWoL5hvMRgMBsNeYX0cg8Fg2AcsnjMYDGPAohHjYYH5OoPBMCosPjEYDAaDYQEtW7bs1KnT008/HRkZOX369HfeeWfJkiUrV65MT09fu3btmrVrVq9evWrVquXLlycnJ8+ZMycmJmb48OHBwcGerT2hLMNTt6OEupVmCPz9/UeNGvV///rXunXrcnJyLl689NdffyELqaqsvHHjxpEjRzIzM5OSkqKiooKCgv72t2Yws1pgh6Y3Jv7+/uPHj09NSzt06NC9e/dgVYvUcKAa4Yecau4fhGoQ/lfBgwflZ387u379+vgp8SEhIQ6sbg1Oz549ExMTs7OzlQ4Bah07BfknFZnbcFJQTTXFUaqqqo4eOfrRokVhYWFNmzaFxWI0Il26dElISMjNzQV1ZqpXTQ+oriZOa6TkTpn8CfuWMqacOnUq+f3kkJAnpOKxmNIIODg4jB49OjMzs6ysTKobWo3iH6ZqF2KGTuTuQrlSCkUEVVVVO3fujIqKcnZ2huW2Pwzl/i4uLpMnTz58+DDhE2KtVZvrL9SOWw0pEP8mup7ffvtt1uxZrVq1gjow6hxn5+bTp0/Pz88n3EKFat1+oDOZkLKaiEaqQQh0OYUXC+fOnevm5gb1aUgM1b7rnAkTJpw+fdq8W2ig3w80sFwILvDvv/8eFxcHtWLUkkGDBu3du9cKt4BJlV2AJvByJTqEcPCCcOGzs7P79esHNWRYQevWrVNTU+luoa9iuGuILkatI6gldKHkPIgHa1FVVbVo0SJXV1eoLUM/Y8aMufDHH4JbQDuro0wpP0L1D+GQ8lq1g1YjDldPnDgxcOBAqDPDLG5ubmlpaZRoIdrXenRfS8tYRLcQEzh6iTFMCiEJCQlQeYYGfXr3zsvLo3uGpbUipbf0QkB1taIoloBzV5QB67h16xYPDw9oBYaSSa9Nun//PsUtLEVRHzKJinrSBbhKjAHSAbFv0iedCCF5J/KeCA6GtmCQLF26lAwYYHBAHStoQHmkRqtdHpjQdK38EjWvNV82vkNRaiTchkfo5s2bQ4YMgRZhNGnSxN3NfevWrbAr0dMCqWmoB0VwlSgfi9AR608uQQUxZqgmoMI7DULofllZZOQL0DQPOT4+PgcPHsQ1Aawm+61Z5RiNWoG1LlJeXn7v3r1bt27dvHmz6GZRcXHx3bt3y8vLYToZolDQeUkdilrPAjQSwRIRQtXVVdHR0dBADy3t27c/efIkb3CNmtXlGRDF4/Xi4uJDhw598803SUlJkyf/c+TIkb169uzaNcjfv0Pbtm1bc3h6e3u3b98+KCioV69eI0eOiIuLS/p30vr16w/+8ktRUREQKLiJHselu4vsZjwOIDU1NS9GvgjN9BDSoYP/2d/OEoMM3chtDS4kK+/27du7du169913w8Of9fHxgSWwBC8vr6FDhyYkJGRlZZWUlBAOwrd7WAo5dOcQIDsvHMyGDRsGs68jbOMZi1+7dmfPmjxDFYpZ4RFyZIe5f/9BVlZWbGysn58fzFikNmby8fGJjo7OyMgo4+dWgovAcvGA8gt/VRN9EHlaUOH27dtPBJsWhTxctG7d5tjRY9ioqgh3jagmB0hewT3fmj9/fpcuXWCWtUPNkzp37rxgwYLCwkJTCcgQQhReWlUkU0jqmOSxByF07tw5b29vmJ/d4+zsvH//fs6MpJmUTqA8QpiYBFfK0aPHJkyY0KJFC5hf/dOqVcu33nrr6tWrgnvwhaIHEhUVwFgVy9mxYwfMye5Zt+4rwogqUC3II9re1I+cO3cuLi6u0ddvent7L168uKKiQtJOCAbqulTzKMcrknZJSf+G2dgxiYnzectBc+iHdIsHDx4kJye7u7vDbBqPPr175+Tk4OJRG4BwSN1jOPBNM54RI0bAPGwatR76mWfCVW2mBm2iiGVk/5Tdo0cPmIcBcHJySk5OlhRVVZfqH8QxLKGgoKBly5YwDzvD29v76hWuVyZNYQXYZO+9956DsbeLvPTSmNLSUl1tgeYk0jUIoVWrVkHp1mJQk2VkZGibSe2s6R4A7xjXr19v4EhrtUF79Ohx8eIlPPRW004LPIvhGTIkDEq3G2JeieFbEG8gqaHQWowa2EZHjhzp0iUASjcwgQEB58+fJ3TXo7PJjaQBVu4vvzg6OkLpdY3VzcB6vL298b1nmQWUaNoNIbRr164GXvpQJ8YKCAjAs1yokorKcLReXY0bRkxMDBRtQCw12cqV3DpQmcI6EW2HEPruu++bOzeHom2Evn37SZuvSL2ozkEFIXT69Olmzepy93bj89RTT3FTeQudgwisHHv27GnevN49w1Knt4jY2FhT5yKh3zl4Q4wbNxbKtWmytmWZ9wyFjUyDUITy8vIauDepJ9asWYODBx6icuAhCP+vwgYcJmfih7Q5OTn16sENyqCBg0yx1EL41x+goqKigABbGoFq4On5yMVL/OQFo2twykHe9xvQvz+Ua6N8t/07UytRAGOs/CC2xahRo6HQWtDozW7s2LGwteh3EZ7lK1ZAobaI6mhDnzUQQp988gkUavvs27tPtInCMkoIW+FhR0FBoatrIzxcrGPSv0yneIY5cG+Ct/24uNT7ILThGTp0KAweEuajCHdhRERdRtNGwMvLq6QE3zzmlSK11jaB+MAp/NlnoVB74eeff8a9LfQQ0TLwbqHwWxh5rFixHEq0LWZMn0FpHIrl+VQQQpmZmVCiMaiTUcv48a+A4KFqFKkh8f/jq44fP+7k5ASF2hA//fiTWuykIybl9wlWBtv1IrlWrVoJt4xlMVQloGL/EIcpCKHKysrHH38cCrUVOnbsiBdXQj0laHZAwm1itGnTJijR7vgKr3hSMQUNIswgFBsbCyXaCvHx8bzmio5TE2mj0YABA6BEOwJ3TOPGjeN9Q739KBEjCDehXWazw45NmzYJYUNt7Ek7jp3j0KFDddKvGxwuuP4lBldtD+F2t0jmEsaku3fvhhJtAheXFng1tlxFdXCDEJ3jIXkrgYOj44kT3G4uhTUozUbyDWmen5+fb/VDuMZse927P1ldhe99KTTXBCFUUV5uw0MtC8nMzBTjKzSFNgih0tJSX19fKFGTxvQJiYkTXzMNOCwBP2Mz+OK/OgS/VcC8Z5CxRFx4XFNT8+STT0KJxmfx4iUy56DGSRoIofT0dCjO8Gj4ssapJk2azJs7V59zgNAiDNsHDx4EJRqfrVu4lymQ2kiYjio8Bis8depUsza1G4QVHlojd9GO+KQwWxH4+3N/hxKNz6FfD4EGAfd4wT+5f7DCzw6z21vmSl566SWTcxCm4H8Iv0TnMFlMGpPa3ssaWrRoUVBQoBY5IKLKeJ5SVVX1xBP2fGMUEBUVpddQJOKzp3HjxkGJOmjMqOzVpo3KWmJiX7kcaSVLaWlp27ZtoUT7JTo62sxshXpcdA7bixx+7fxu37pNcQ6qnjw4KULoypUrHo88AiUaGKtbIb4wNnYC36kobKVEbj3sHGPGjIFyDY6/v/+9u9y3cGTakPBbh0l1pTd0Xb582fMR+lpRq6vBaDgQuiTMS8CG0jKXHCk9Qmj4iOFy2YbHv4P/nTt3JG0pQ1E8/JQdFULln3/+6ePtBSXaL8uXL4ejUWV8NR3EnxTjf/H06dMHSjQ4Pt4+N4tuqjYFbuBBPCggjiOEysrKHnvsMSixjjBg7NmetZ3vVngDqAzIOPAZLiE/B+RtVV5ebnvrrt3d3S9fumxyDpPK4oCUMAL5RAlfEhoaCiXaKc2aNVN/65WKoxC2unrlqoeHrX3jx8nJ6dSpUzBa8v8p/YX8C4fKF1+MhBINSe3jUEBAYGVFJf96STwI0wHx6vTc3Fwo0SbYs3s35xxAX26BIP4hOovww+RGCKH5786H4uyU8S+Px+1BUh9C8xhp2v/V+q+gRJsgPV33onMpbPBhBSG0eXMGFGenfL1+PdH5UvxAhmQo0Tnmzp0LJdoE8/gZmhn/UHyHAF9y8eLFRv4WWoPg6up67eo1LRPR3AWnxoYKGzwYCrUJRo4cJTgHRUEFRBp8tyM8PBxKrE9qP3qwgsjIFzVNRD+Kxxx4zm+rX5xs79cefy8e6iZERckichOIQ63U1JVQot3xv//+Tz5mV/EG5Q0h3kRZ27OgRFvB0cHxV/xgFqOqOAQ3puvXr9vHnno1unbtWlHOvY6S15n7h24h3mOone+MmTOhUBtiyZKPRefAGsIGQAsr+FYHp/zs2bOgRDvC9CobulNAyOWW+PZX586doVAbYviw4UKfitFrBS49/4rq81avnjU4gQEB9+8/oPa5Zs2Ex2Q//vgjFGpbuLm5XeHfKimzgZruwnGhMQmRc8YMKNQqrB5vWn2hNv/5z7cqnsGjZiIebJn4KfFQqM2xKm2VlhVI5BbBJigqKvLysreHcKNHjeYbjD6zAPhmU1JS0qZNGyjX5hg8eLCsZ9GN1Lmkf2l7i401cHNzy8/Pl01f6XGCfhTbJOXzz6FcW8TR0fHokaOScwg3y1UVJ07xP7BjvfCC/XzzbLX8xrHseYqGWYjWUl1d3T0kBMq1UaZMmaIVRdUn99Lg6+rVq5Zu3TEm06ZOw3MxcWilpTsVe9tf7u7ufgm/3NkSTNuv+V523759zs7OULRNER4eXlVVpW4H4bhy8C61Kxw2tHcx1dMIuh556y1u3466XWhIa5/Eb+KtXbsWyrUdQp8KvcW/Hp/TCJtBChvq8UNIT/Swa9asgaJtnZYtW5oNHpRz4qdW+T+4H0uWLIGibYHg4GC1F1sTYw754IP4S1pde/fuXX9/fyhdE9vYVPoa3jpLM5AJKVQQsVQ6hQ308ccfQ9HGJjQ0VPAMmhtQ/iQhYoYNP6A3i6ODQ25uLraRpoNoGQvbaPly4Y0lxm8VQ4cMLS4u5sYKklbUToR6kID/dt1RPV8oCwoKio6OTkxMXLZsWUpKyoIFCya99lrv3r31XNuY9O3b19SPUjFjIlMb2rJli/GfVsfHx+NvWst0IKKjBmTgxK//6tWrF8yAoE2bNm+++WZubq70bTnAmTNnPvzww06d6mvldh3w6aefioMsc+bBkKlEK2Ntjx07FhJi0F2Tzs7OK1aswOUUe0k5Gtor1uUjhN5++22Yh4iDg8O8efOuXeMWDQk5yh2LbFS3b99OTEx0cuK+2GK4uOvi4oI/JCvTXola90wc4Qdod6ZMnQLzaGz69ev366+/ivVEUwHDOYHaOQE8zPr+hx9gHiIBAQE/Cu9rFLNTgfSSvXv3dqq3zR+1IiSk+4MHag8kRcxZjWwN3377rbTPpXFbg6ur6wfvfyDdzMAzEfxLVnLyD00QQhcuFKh9dLj/0/2vX79B5kVAN6C0N7+gsCAoKBBKNALTpnE3Cun+Qd3vRYFPJD68LSkpmTNnTuPeJXv55fFnTp9R1UtC2lhAcxLpEI4Z9+/f79O3L8yJJzQ0FH9XULhAl9GEOTF2uz/OnzfofeeVn68EvaOeaEEF2xEhdPLkyZiYV5yaNvRLfSMjI3NyDpjcQr8eQkpiT5d4BktT20Hv5eV14cIF/oapeIFFiI3qB/UOy3pqH70dHR137NhBNjJKO7IEwUH494lNmzbN09MTZlnXtGrVKi4uDi+FxFishVi34CosbdYbqgvhvvlmg7xpCXFUP1L8mDhhApRuBDw8PPLy8swEYQuR6unatWtpaWlhYWFN6zqQODk5DRgwYMWKlEv8fk/JLcygrDnFMEG60YcQWvDeApixSHi48MlmfIleiJTkw5r8/PwG+DKaNXTo0EH2QU1z6DSFZGLc1yxdujQiIsLHxwdmbwm+vr4RERGfffbZyZPca0MF+GLrKro6wlp8/Jtn4cKFMHuCnTt36nJHOKyhRClsqMhI0+bT2vcJdUlgYOAl8ptWauj0CxEpbEqUlJTs378/JSVl6pQpI0aMCAoKatvWx9XVFbzTsmnTpm5ubr6+viEhIREREa+//npqauqBAwekr0pjYH7a4MIrVSDESJKTk98nywPg9tZWcntrSTH64YogLwZCaN06Az/R7Pb443h4JRafhtpxDchAqqCioqL45s0LFy4cP3784MGD+/fv//nnA4cPHz5z5kxhYWFJSQm351uBNcUwCy8Ty9e42YV5febrQkn0oOi4lJNqfPPU0DfXO3XqhOeBimBIA2so/AtPqqLpK6qQEjB6J9sayKTiGqqqqo6PN79mWByKiigKAwoMy68oOULozp07fn7tYE6GwtfXNycnR61GSMycVkPZjNQxLTXiHQmeVqJPtuyJibjnDyFUXFw8arSub3JhE1GyUx4xi5h7dY2ZBUSGwMXFZePGjWb8Q7uOqSepBzHWnTJ7FqOSRtINa3r06NHg4GBoCxqODg54OCyXp4CWr3JuJC1KRQj17NkTZmZMEhMTgX+YGhxUUB39KWmJZZ+vIFGYWIm5quPnCGLPlp6+2uz7BKQBs4ODQ95xbvIP3cN8oVTS8HfDqmuqu3fvLs/TwIyOiMBTGIUZ1DGbUrSOuXSWQ7M79gDlQamxlpaWTpw4EWpujuzsbMvMogBfyf0r3la5detWW1+DvfhVe0r96KOPZmRkCIagWV8FzaQq7V5maTIN9beKEAogIZ8N1mjbtm2BgdY891r/9decQZS+QeYl/VaWVHEEf0jQ0VG7NhocPcWZ/M/JN25wDx6FxmJFi9FflwI60mvLhNNFocxYiWvXrsVPNs1K9BiBZPas2VaGDVqR8UQpNTUVZmMr+Pn5rVu3TvAPK+yiWZGWidMURUWI4TyVlZUpKSm1fBAaGBhY/kBcXWa2OLRwIpsx8QwfbmuvuQWMHDnywAHhyacsqpo1kBq6L1QZmgLobib59JYtW+rq/ZnbtmUJZjAPiGEQ/MFvQ98B08+rr75KPtqAuiqQpdBo9xqnMGYTyCEf7mzfvj0sLAxqUguGaHznXAO5n0gzppiYGJiB7dLc2Tk+fvKxY9xaQ702Ul+QRxvaaWIaloIT5HCTo6KiYsPGDQMHDoQK1AXCZzdlvYa8QIriAXAhs7P32uHn0pycnP4R9Y9du3aZagNjetVYPQP2HREUFhYuWry4W7d6/IBhWx+fwsKLQsOwyL35MuNy3r17t5t9f2WxZ8/QpUuXXviDe25nwjKDmUfN38g8b926lZGRERUV1bKlOyxlrVG27r59+ty7p/ldChGlNXCBn3/+eSjULnF1bfHcc8998cUXwuoQArWmJS6mNANvWSEdOZKQuHHjxubNmydOnNiu3aOwWPVM+DPheMcULLQK0i24ysqq8ePHQ3F2j4uLy6BBg+bPn//d99+TWzkA0GwikivgFFRvwM/J9u3b99FHH40aNap169awEA1It27dwNNKZZzASLoUFBQ08DtejYiHh0f//v2nTp2akvL57t27z58/j+OwpZSVlRUUFOzdu/fLL7+cPWt2WFiYt5HeRNXUySkhIeHyZdOaRQGFZ5eXl6elpaltdDAQyk60vmne3KVDhw79+/cfM2bMjBkzkpKSli1blp6evmHDhoyMjM2bMzdv3rxx48bVq1evWLF84QcfvDHrjejo6IEDB3bs2NHNzRWKMxienp4zZ87cs2dPiXzFGvaJvLy8hQsXdu1q18NPhll8fHwGDBgQPXbspEmTYl99ddiwYV26dMH7HxkMBoPBYDAYDAaDwWCo0PB3sRgMBoPBYDAYDEYdwYbzDAaDwWAwGAwGg8Fg2Be1mevX5lpGbcCWZ/ZnMBgMBoNhF7BBDaPuYV7FYDDqGhZXGEaH+SiDwWAwGBbx/+V5hNrNgO5yAAAAAElFTkSuQmCC';
const ORBIT_ICON_PNG = 'iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAAAZuSURBVHhe7ZpbSBVbGMczq4foRmhE2o1ukFmW7qM9BFKe0lK6iEJ0e1Es6KkI05OFFBL50FVP9NCD5yHSooduL+U1U8vz0IlSOUJX8BqVx0ua+h2+0TXMXv+Z2Xv2JWhPf/gR/F3f+r612jNrzZqZMMG16CfHI8mdBApuSQ4KNEwlNw5UdCU3CnRsPXjBrwn4NQE6pt0Aw26AYTfAsBtg2A0w7AYYdgMMnzNjxgxatmwZxcXF0caNGykhIYE2bNhAkZGRNGfOHGj/gwHDa+bOnUvp6elUXPwnNTQ0UEdHBw0PD5Oevn79Sq9evaKbN2/S4cOHaeXKldCfnwHDYxITE5WBfPnyRR6n2xoZGaGamhrKyMigadOmQQ4/AIZltm3bRk+e1DqPZJRodHTUMlq9efNG+VUEBQVBTh8ChtvMnz+fysrKnIqWB+QpPIFC9XV15IiJgfw+Agy32LFjB3V0dLo9cDPJbfUmYnBwkA4ezII6fAAYLjmefdxl8Xr69u2bcn/4/Pkz9ff1y39WJPcj93f69Gmox0vAMKWgoMC0WK1aWlqouLiY9u7dSw7Hb7Rw4UIKDQ2lkJAQCg8Pp9WrV9P27dvpzJkz9PTpU6dYuV9t3/n5+VCXF4BhyIk/TrhV4IMHDygpKYkmT54MfZjB13lJSYlbOfbv3w/xHgKGLqm7dhkWJsT/48nJyRBrlfj4eGpubtbNJfINDAzQihUrINYDwADCwsKU61avICFeDWbOnAmxnjJ79myqqqzSzSnyVlRUQJwHgAGUlY4tdXIRopBr165BjC/gjdDLf17q5hbaunUrxFkEDCdiY2PVZHpF3L17F2J8SeSqSGUJNMr/6NEjiLEIGE7cvn3bMHlbW5vyU5VjfM3ly5cNa/j+/TstXrwYYiwAhgovVbx2y8lpPHlmRgbE+AN+kuSBynWIScjMzIQYC4Chwg8k41kh6fv372nKlCkQ4y+eNTwznIDr169DewuAoVJS8pdh0osXL0J7f3L16lXDWiorK6G9BcBQaXzeCEnF3jw9PQ3a+5OTeSehFjEBL168gPYWAEOBf95v376FpEK8Osgx/iQ3JxdqEfXwgYrc3gJgKEydOpU+fvwISYWio6Mhxp8UFhZCLaKexsa/ob0FwFAIDg6m1n9bIanQ5s2/Q4w/uXfvHtQi6rl//z60twAYKjXVNYZJjx49Cu39Be8Iuzq7DGs5e/YsxFgADJWioiLDpFVVVdDeX6SlpRnWweInTznGAmCo7No5/gSok5j/dTgcEOMPnj97bjgBnZ2d3h6egqHC5/nd3d2GyX/EryArK0s3v6jhypUrEGMRMJw4f/68aQE5OTkQ4yt4penvHzs608vN2+OlS5dCnEXAcCI8LIz6evsMi2AdOHAA4rwlImKV8rCll1fkvnDhAsRNmjRJQfZNAAPIzs42LYR15MgRiPOULVu2UFeX/l1f5OR3BtOnT1djkpNT6M6dO9Ta2qrAT7GbNm2CvnUAAwiaGETV1dWmBbFKS0tp0aJFEO8us2bNonPnxjY8Zrn4Ndv69evVOLFa6cmNSxQMXebNm6e7M5QngY+9eV22cl63YMECpVB+whSS+9fm2Ldvnxqbmzu2RdaLEUpKSoScGsAwZM2aNfTp0yfdZHLSoaEhKi8vp7y8PEpJSaG1a9fSkiVLlJtWVFSU8jrteHY2PXz4kHp7e9U4uT+530OHDqn1hISEUu9/Y7Fye23c48ePYSwawDCFi//w4YOoFhLKBWvFd21xsCFLjpf7GhwcUt4vaGvhE+ixYON4Vnt7u/JsI49lHDBcwj9ZcWLrqnhRhJ7kdjJCTU1NTte8YPfu3S77YbnYLIHhFvzG9tSpU+qRmatCrCDENzveh2jv9lqi161zmZtVW1sLsRrAsERERATduHHDqXCzgozQigfOffLlJufTMjFoItXX1RvmE5IvHQkwPIKLvXTpEr17904zFGtqbm5RVhCeVLl/I/j9Yk9Pj9qHPJm3ym5BjAQYXsE3G/4OiC8Pfmfw+nWTsnLw2T5//cHway3+bIaPsviN0rFjx5Tvhyzu4FR4heGvSrTq6+tTdopu9AmGT+F7Bb874A0S7w2WL1+u3ET5QUtu6y0ORwzt2bOHUlNTrWzIwLAbYNgNMOyGItm0C6rkP9iFXxNg50nQldwoUDGV3DjQcEtyUKDgkeROfjZM9T9bHnsTxwBoFwAAAABJRU5ErkJggg==';
const HEALTH_PATH = '/__relay_health';
// Speed test: the page, and the endpoints it measures (see handleSpeedApi).
const SPEED_PATH = '/speedtest';
const SPEED_API = '/__relay_speed/';
// Privacy switches chosen in Settings (cookie on the relay's origin).
const PRIV_COOKIE = '__relay_priv';
// Security headers for the relay's OWN pages (home, settings, cookies, login):
// no MIME sniffing, no framing by another origin, and no Referer to other sites.
const OWN_PAGE_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "frame-ancestors 'self'",
  'Referrer-Policy': 'same-origin'
};
// Targets the relay refuses to connect to, besides the built-in ones (localhost,
// private / loopback / link-local / reserved IP ranges, .local / .internal ...).
// Put your own hostnames here as a regex, for example /(^|\.)example\.corp$/i.
const TARGET_DENY_HOSTS = /^$/;

// "Real path" mode (EXPERIMENTAL). Sites whose client-side router reads
// location.pathname (Next.js, React Router, GitHub's React apps) can't work
// under a path-embedded scheme: they see "/https://host/page" instead of
// "/page", fail to match their routes, and crash or leave widgets inert.
// For these hosts the injected script rewrites the ADDRESS BAR to the real
// path right after load (relative-URL resolution uses our <base> tag, not the
// address bar, so loading is unaffected) and remembers the real origin in a
// short-lived cookie so a reload of the bare path can be routed back.
// Trade-off: the address bar no longer contains the embedded target.
// Which sites use it is the visitor's choice, per site, made in Settings
// (/settings -> Browsing mode) and remembered in the MODE_COOKIE cookie. Every
// site starts in original mode.
const MODE_COOKIE = '__relay_rp';
// Optional second hostname for GAME FRAMES, chosen in Settings (Game frames) and
// remembered in this cookie. See the iframe redirect in handleRelayRequest.
const FRAME_COOKIE = '__relay_gfo';
const MODE_MAX_SITES = 40;
// Sites known to need real-path mode (client-side routers that read
// location.pathname). Offered as one-tap buttons in Settings, never applied
// automatically.
const SUGGESTED_REAL_PATH = ['openfront.io', 'poki.com', 'playhop.com', 'crazygames.com', 'github.com', 'bbc.com', 'bbc.co.uk', 'react.dev'];
const CTX_COOKIE = '__relay_ctx';
const DEBUG_PATH = '/__relay_debug';
// OPTIONAL speed switch, OFF by default: hostnames matching this are answered
// with an empty 204 instead of being fetched, which removes analytics and ad
// requests (each one is a full Worker round trip) from every page. Blocking
// can break pages that expect these scripts to exist, which is why it is off.
// To try it, replace /^$/ with something like:
//   /(^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|facebook\.net|hotjar\.com|scorecardresearch\.com)$/
const BLOCKED_HOSTS = /^$/;
const COOKIES_PATH = '/cookies';

// ---- Gaming sites -------------------------------------------------------------
// Game portals (Poki, PlayHop, ...) host each game in a cross-origin iframe, load
// big wasm/data bundles with fetch()/XHR, talk to an ad SDK and to the portal
// through postMessage, and spend most of their load time on ad and analytics
// requests that rarely survive a relay. Set GAME_MODE to false to turn all of
// this off.
// A request is in "game context" when its target host OR the page that made it
// (from the Referer) matches GAME_HOSTS. Add portals here.
const GAME_MODE = true;
const GAME_HOSTS = /(^|\.)(openfront\.io|poki\.com|poki-gdn\.com|poki-cdn\.com|playhop\.com|games\.yandex\.(ru|com)|yandex\.net|yastatic\.net|crazygames\.com|gamedistribution\.com|gamemonetize\.com|y8\.com|itch\.io|itch\.zone|kongregate\.com|newgrounds\.com|ungrounded\.net|miniclip\.com|armorgames\.com|addictinggames\.com)$/i;
// Ad and analytics hosts, refused in game context (GAME_BLOCK_ADS). Header bidding
// (Prebid) fires a dozen auctions at once at page load, each with a ~2 s timeout,
// and through a relay they time out ("signal is aborted without reason"), so a
// game's start waited on ads that were never going to arrive. Refusing them at once
// is faster: a POST (an auction, a log beacon) is answered 204 - OpenRTB's own "no
// bid" - and anything else (a script, a pixel, an ad frame) gets an empty 403, which
// is what a browser ad-blocker looks like to an SDK (the script's error event
// fires), so the SDK takes its "no ads" path. Settings -> Privacy and sign-ins ->
// "Allow ads on game sites" turns it off for one browser; set GAME_BLOCK_ADS to
// false to turn it off for everyone.
// Game PORTALS built as client-side apps (poki.com, playhop.com, crazygames.com)
// need real-path mode (Settings -> Browsing mode), because their routers read
// location.pathname. Only the portal belongs there, never the game's own host
// (poki-gdn.com...): real-path mode keeps ONE real origin in a cookie shared by
// every frame.
const GAME_BLOCK_ADS = true;
// Ad-serving domains used by banners, video players and ad auctions.
// Keep general-purpose analytics, login and tag-management hosts out of this list.
const WEB_AD_HOSTS = /(^|\.)(doubleclick\.net|googlesyndication\.com|googleadservices\.com|googletagservices\.com|imasdk\.googleapis\.com|2mdn\.net|amazon-adsystem\.com|adnxs\.com|rubiconproject\.com|pubmatic\.com|openx\.net|smartadserver\.com|adsrvr\.org|bidswitch\.net|teads\.tv|taboola\.com|outbrain\.com|criteo\.(com|net)|casalemedia\.com|indexww\.com|sharethrough\.com|yieldmo\.com|triplelift\.com|freewheel\.tv|fwmrm\.net|innovid\.com|spotxchange\.com|adform\.net)$/i;
const VIDEO_AD_PATH = /^\/(?:pagead\/ads|gampad\/(?:ads|live\/ads)|api\/ads\/(?:vast|vmap)|vast\.xml|vmap\.xml)(?:\/|$)/i;
const TRAFFICJUNKY_HOST = /(^|\.)trafficjunky\.(com|net)$/i;
const PORNHUB_HOST = /(^|\.)pornhub\.com$/i;
const REPORTED_PREROLL = /\/(?:1150544|1209221)_video\.mp4$/i;

// Inline player options may span several HTMLRewriter text chunks.
class PornhubPlayerOptions {
  constructor() { this.parts = []; }
  text(chunk) {
    this.parts.push(chunk.text);
    if (!chunk.lastInTextNode) { chunk.remove(); return; }
    const script = this.parts.join('').replace(/(["']?)\bvastXml\1(?=\s*:)/g, '$1_orbitDisabledVast$1');
    this.parts.length = 0;
    chunk.replace(script, { html: true });
  }
}
// AdAway default hosts list (CC BY 3.0), matched by exact hostname.
let shieldHosts = new Set();
let shieldRefreshAfter = 0;
function refreshShieldHosts(ctx) {
  if (Date.now() < shieldRefreshAfter) return;
  shieldRefreshAfter = Date.now() + 300000;
  ctx.waitUntil((async () => {
    const response = await fetch('https://raw.githubusercontent.com/AdAway/adaway.github.io/master/hosts.txt', {
      cf: { cacheEverything: true, cacheTtl: 86400 }
    });
    if (!response.ok) return;
    const body = await response.text();
    if (body.length > 2000000 || !body.startsWith('# AdAway')) return;
    const hosts = new Set();
    for (const match of body.matchAll(/^127\.0\.0\.1[ \t]+([a-z0-9.-]+\.[a-z0-9-]+)[ \t]*\r?$/gmi)) {
      hosts.add(match[1].toLowerCase());
    }
    if (hosts.size < 100) return;
    shieldHosts = hosts;
    shieldRefreshAfter = Date.now() + 86400000;
  })().catch(() => {}));
}

function recordShieldBlocks() {
  try {
    const storage = window.sessionStorage;
    const key = 'orbit.shield.requests';
    new PerformanceObserver(list => {
      const count = list.getEntries().filter(entry =>
        entry.serverTiming && entry.serverTiming.some(metric => metric.name === 'orbit_shield')
      ).length;
      if (count) storage.setItem(key, String((Number(storage.getItem(key)) || 0) + count));
    }).observe({ type: 'resource', buffered: true });
  } catch { /* Resource timing and storage depend on browser support. */ }
}

const AD_SLOT_STYLE = '<style>.adsbygoogle,.ad-slot,.ad-banner,.advertisement,.ad-container,[data-ad-unit],ins[data-ad-slot],[data-ad-client][data-ad-slot],div[id^="div-gpt-ad-"],iframe[id^="google_ads_iframe_"]{display:none!important}</style>';
const GAME_AD_HOSTS = /(^|\.)(googlesyndication\.com|doubleclick\.net|googleadservices\.com|googletagservices\.com|googletagmanager\.com|google-analytics\.com|imasdk\.googleapis\.com|2mdn\.net|adnxs\.com|appnexus\.com|amazon-adsystem\.com|rubiconproject\.com|pubmatic\.com|openx\.net|casalemedia\.com|indexww\.com|smartadserver\.com|adsafeprotected\.com|moatads\.com|doubleverify\.com|iasds01\.com|scorecardresearch\.com|hotjar\.com|connect\.facebook\.net|media\.net|a-mo\.net|richaudience\.com|unrulymedia\.com|3lift\.com|triplelift\.com|ay\.delivery|sonobi\.com|33across\.com|yellowblue\.io|connectad\.io|nexx360\.io|ingage\.tech|4dex\.io|marphezis\.com|presage\.io|intentiq\.com|fuseplatform\.net|adform\.net|improvedigital\.com|onetag-sys\.com|teads\.tv|sharethrough\.com|gumgum\.com|yieldmo\.com|taboola\.com|outbrain\.com|bidswitch\.net|adsrvr\.org|liveintent\.com|id5-sync\.com|bluekai\.com|krxd\.net|permutive\.com|lijit\.com|sovrn\.com|adkernel\.com|mgid\.com|adsco\.re|bat\.bing\.com|t\.poki\.io|an\.yandex\.ru|adfox\.yandex\.ru|adfox\.ru|yandexadexchange\.net|yabs\.yandex\.ru|adfstat\.yandex\.ru|criteo\.(com|net)|mc\.yandex\.(ru|com))$/i;
// File types that count as game assets: edge-cached and long-cached even when
// fetched via fetch()/XHR (which the normal rules treat as uncacheable).
// Hosts that serve the GAME ITSELF (the iframe document), as opposed to the
// portal around it. Their pages are a canvas and a script: the client script
// runs in "lean" mode there (no DOM mutation watcher, which only costs frame
// time on a page that keeps updating its own DOM). A host missing from this list
// still gets lean mode at runtime when it has a canvas and almost no links.
const GAME_FRAME_HOSTS = /(^|\.)(poki-gdn\.com|html5\.gamedistribution\.com|itch\.zone|ungrounded\.net|gamemonetize\.co|games\.crazygames\.com|openfront\.io|yandex\.net|yastatic\.net)$/i;
// Game traffic is retried more eagerly than ordinary browsing: one server-side
// retry of a GET that failed with a transient 5xx / Cloudflare edge status, and
// up to two client-side retries of a game's fetch() on a network error or such a
// status. A game that fails to load one asset usually stops loading altogether.
const GAME_RETRY = true;
const GAME_ASSET_PATH = /\.(wasm|unityweb|data|bundle|pck|mem|symbols|glb|gltf|ktx2|basis|atlas|skel|fnt|ogg|mp3|wav|m4a|br|gz)$/i;

// ---- IP widget ----------------------------------------------------------------
// A small widget on the homepage (and behind an "IP" button in the diagnostic
// panel) showing the visitor's real IP, as Cloudflare sees it, and the IP that
// sites see when the relay fetches for you. /__relay_ip returns both as JSON.
//  - "you": the CF-Connecting-IP of this request, with the country and network
//    Cloudflare derived from it.
//  - "sites see": the relay's outbound address, found by asking an IP-echo
//    service from inside the Worker (so it is what an outside site sees right
//    now; Cloudflare may use several outbound addresses, so it can vary).
//    The lookup runs in the background, never blocks a page, and is cached for
//    a minute. The echo services only ever see the Worker's own address.
// PRIVACY: pages the relay serves share its origin, so a script on a proxied
// page can fetch /__relay_ip as well - see the README. Set IP_WIDGET to false
// to remove the endpoint and both widgets.
// TOGGLE-ONLY (v0.12): the homepage widget is hidden until its header button
// is pressed, and it never restores itself — every fresh page load starts
// with it off, so no /__relay_ip request (and no outbound echo lookup) ever
// happens until the visitor asks for one.
const IP_WIDGET = true;
const IP_PATH = '/__relay_ip';
const IP_ECHO_URLS = ['https://api64.ipify.org', 'https://icanhazip.com', 'https://checkip.amazonaws.com'];
const IP_LOOKUP_MS = 2500;
const IP_BUDGET_MS = 5000;
const IP_CACHE_MS = 60000;
let relayEgressCache = { at: 0, value: null };
let relayEgressInflight = null;

function cleanIp(text) {
  const t = String(text || '').trim();
  if (!t || t.length > 45) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return t;
  if (t.includes(':') && /^[0-9a-fA-F:.]+$/.test(t)) return t;
  return null;
}

async function lookupEgressIp() {
  const now = Date.now();
  if (relayEgressCache.value && now - relayEgressCache.at < IP_CACHE_MS) return relayEgressCache.value;
  if (relayEgressInflight) return relayEgressInflight;
  relayEgressInflight = (async () => {
    const deadline = Date.now() + IP_BUDGET_MS;
    for (const u of IP_ECHO_URLS) {
      const left = deadline - Date.now();
      if (left < 300) break;
      try {
        const res = await fetchWithTimeout(u, { headers: { 'Accept': 'text/plain', 'Cache-Control': 'no-cache' } }, Math.min(IP_LOOKUP_MS, left));
        if (!res.ok) continue;
        const ip = cleanIp(await res.text());
        if (ip) {
          const value = { ip, source: new URL(u).hostname };
          relayEgressCache = { at: Date.now(), value };
          return value;
        }
      } catch {
        // try the next echo service
      }
    }
    return null;
  })();
  try {
    return await relayEgressInflight;
  } finally {
    relayEgressInflight = null;
  }
}

async function ipInfoResponse(request) {
  const cf = request.cf || {};
  const ip = request.headers.get('CF-Connecting-IP') ||
    (request.headers.get('X-Forwarded-For') || '').split(',')[0].trim() || null;
  const relay = await lookupEgressIp();
  const body = {
    you: { ip, country: cf.country || null, city: cf.city || null, region: cf.region || null, asn: cf.asn || null, org: cf.asOrganization || null },
    relay: relay ? { ip: relay.ip, source: relay.source } : null,
    colo: cf.colo || null
  };
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
  });
}

// Derived-host aliasing. Some sites build server names from location.hostname
// - Proton turns account.proton.me into account-api.proton.me - and under the
// relay location.hostname is the RELAY'S host, so the page asks for names like
// relay-api.<your domain>, which do not exist. When the page's real site is
// known (from the Referer), such a name is translated by applying the same
// derivation to the page's real host:
//   <relay label>-<suffix>.<relay rest>  ->  <page label>-<suffix>.<page rest>
//   <prefix>.<relay host>                ->  <prefix>.<page host>
// (relay-api.whitedragon.us.ci seen from account.proton.me becomes
// account-api.proton.me). Set to false to turn it off.
const DERIVED_HOST_ALIASES = true;

function mapDerivedHost(targetHost, relayHost, pageHost) {
  if (!targetHost || !relayHost || !pageHost || targetHost === relayHost || pageHost === relayHost) return null;
  const rd = relayHost.indexOf('.');
  const pd = pageHost.indexOf('.');
  if (rd < 1 || pd < 1) return null;
  const rLabel = relayHost.slice(0, rd);
  const rRest = relayHost.slice(rd + 1);
  const pLabel = pageHost.slice(0, pd);
  const pRest = pageHost.slice(pd + 1);
  if (targetHost.endsWith('.' + relayHost)) return targetHost.slice(0, targetHost.length - relayHost.length) + pageHost;
  const td = targetHost.indexOf('.');
  if (td > rLabel.length && targetHost.slice(td + 1) === rRest) {
    const tLabel = targetHost.slice(0, td);
    if (tLabel.startsWith(rLabel + '-')) return pLabel + tLabel.slice(rLabel.length) + '.' + pRest;
  }
  return null;
}

// A hint for the error page when an address is a name under the relay's own
// domain that nothing could translate.
function derivedHostHint(targetHost, proxyOrigin) {
  try {
    const relayHost = new URL(proxyOrigin).hostname.toLowerCase();
    const rd = relayHost.indexOf('.');
    if (rd < 1) return '';
    const rest = relayHost.slice(rd + 1);
    const h = String(targetHost).toLowerCase();
    if (h !== relayHost && h.endsWith('.' + rest)) {
      return 'This name sits under the proxy\'s own domain (' + rest + '). Some pages build server names from the address they are shown at, ' +
        'and orbit. can only translate those when it knows which site the page really belongs to.';
    }
  } catch {
    // no hint
  }
  return '';
}
// ---- Cookie jar -------------------------------------------------------------
// Per-site cookies, so logins and sessions work. The Worker has no storage of
// its own, so the jar lives in the VISITOR'S BROWSER as cookies on the relay's
// origin: every upstream cookie becomes ONE relay cookie, named
//
//   __rj_h.<b64u host>.<b64u path>.<b64u name>   HttpOnly - marked HttpOnly upstream
//   __rj_s.<b64u host>.<b64u path>.<b64u name>   readable - the rest; document.cookie
//                                                 in the injected script is a shim over these
//
// with the value base64url(JSON [value, expiresMs (0 = session), secure,
// hostOnly, sameSite]) (sameSite: 0 None, 1 Lax - also the default, 2 Strict).
// One relay cookie per upstream cookie matters: parallel responses (a page and
// its XHRs all setting cookies at once) each touch only their own cookies, so
// none can overwrite another's - a blob per site would lose cookies, and with
// them logins, to that race. The host part is the cookie's Domain attribute
// (or the exact host for host-only cookies), so a request to a.example.com
// finds cookies filed under a.example.com, example.com, ... On each request
// the matching cookies become an ordinary Cookie header for the target, and
// each upstream Set-Cookie becomes one relay Set-Cookie (set or expire).
// Requests that carry jar cookies are personalized and bypass every cache.
// Set COOKIE_JAR to false to turn the jar off.
const COOKIE_JAR = true;
const JAR_PREFIX = '__rj_';
const JAR_COOKIE_MAX = 3800;      // one relay cookie, name + value (browsers cap a cookie near 4 KB)
const JAR_SITE_MAX = 10000;       // all of one site's cookies together (large sign-in providers set many)
const JAR_MAX_CHUNKS = 5;         // a value too big for one relay cookie is split over up to this many
const JAR_BUDGET = 14000;         // every jar cookie together; keeps the Cookie header under Cloudflare's 16 KB per-header limit
const JAR_MAX_AGE_MS = 400 * 24 * 3600 * 1000;
// There is no public-suffix list in a single-file Worker; these multi-label
// suffixes are the common ones, so a site cannot set a cookie for "co.uk".
const TWO_LEVEL_SUFFIXES = new Set([
  // second-level registries of country domains
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp', 'ed.jp', 'gr.jp',
  'co.nz', 'org.nz', 'ac.nz', 'govt.nz', 'net.nz', 'school.nz',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'edu.in', 'nic.in', 'res.in', 'firm.in', 'gen.in', 'ind.in',
  'co.kr', 'or.kr', 'ne.kr', 'ac.kr', 'go.kr', 're.kr', 'pe.kr',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
  'com.mx', 'org.mx', 'gob.mx', 'edu.mx', 'net.mx', 'com.tr', 'org.tr', 'gov.tr', 'edu.tr', 'net.tr', 'gen.tr', 'web.tr', 'biz.tr',
  'com.sg', 'edu.sg', 'gov.sg', 'org.sg', 'net.sg', 'com.hk', 'org.hk', 'gov.hk', 'edu.hk', 'net.hk',
  'com.tw', 'org.tw', 'edu.tw', 'gov.tw', 'net.tw', 'com.ar', 'org.ar', 'gob.ar', 'net.ar', 'edu.ar',
  'co.za', 'org.za', 'gov.za', 'ac.za', 'net.za', 'web.za', 'co.id', 'or.id', 'ac.id', 'go.id', 'web.id',
  'co.il', 'org.il', 'ac.il', 'gov.il', 'net.il', 'muni.il', 'com.my', 'org.my', 'gov.my', 'edu.my', 'net.my',
  'com.ph', 'org.ph', 'gov.ph', 'edu.ph', 'net.ph', 'com.vn', 'org.vn', 'gov.vn', 'edu.vn', 'net.vn',
  'com.ua', 'org.ua', 'gov.ua', 'edu.ua', 'net.ua', 'in.ua', 'kiev.ua',
  'com.pl', 'org.pl', 'net.pl', 'edu.pl', 'gov.pl', 'waw.pl', 'com.pt', 'org.pt', 'gov.pt', 'edu.pt',
  'com.es', 'org.es', 'nom.es', 'gob.es', 'edu.es', 'com.gr', 'org.gr', 'gov.gr', 'edu.gr', 'net.gr',
  'co.at', 'or.at', 'gv.at', 'ac.at', 'co.hu', 'org.hu', 'co.th', 'or.th', 'ac.th', 'go.th', 'in.th', 'net.th',
  'com.co', 'org.co', 'net.co', 'edu.co', 'gov.co', 'com.pe', 'org.pe', 'gob.pe', 'edu.pe', 'com.ve', 'org.ve',
  'com.uy', 'com.ec', 'com.gt', 'com.pa', 'com.do', 'com.py', 'com.bo', 'com.ni', 'com.sv', 'com.hn', 'co.cr', 'co.ve',
  'com.eg', 'org.eg', 'gov.eg', 'edu.eg', 'com.sa', 'org.sa', 'gov.sa', 'edu.sa', 'com.pk', 'org.pk', 'gov.pk', 'edu.pk', 'net.pk',
  'com.bd', 'org.bd', 'gov.bd', 'edu.bd', 'net.bd', 'com.ng', 'org.ng', 'gov.ng', 'edu.ng', 'com.gh',
  'co.ke', 'or.ke', 'go.ke', 'ac.ke', 'co.tz', 'co.ug', 'co.zw', 'co.zm', 'co.bw', 'com.np', 'com.lk', 'com.kh', 'com.mm',
  'com.kw', 'com.qa', 'com.lb', 'com.jo', 'com.om', 'com.bh', 'com.dz', 'com.tn', 'com.ma', 'co.ma', 'com.cy', 'com.mt',
  // private suffixes, where unrelated people host sites: a cookie must never be
  // set for the suffix itself, and two sites under it are different sites
  'github.io', 'gitlab.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'web.app',
  'firebaseapp.com', 'appspot.com', 'blogspot.com', 'azurewebsites.net', 'cloudfront.net', 'glitch.me', 'repl.co',
  'replit.app', 'replit.dev', 'onrender.com', 'fly.dev', 'surge.sh', 'neocities.org', 'webflow.io', 'railway.app',
  'deno.dev', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'duckdns.org', 'ddns.net', 'cloudapp.net',
  'azureedge.net', 'googleusercontent.com', 'bubbleapps.io', 'carrd.co', 'notion.site', 'codesandbox.io', 'csb.app',
  'stackblitz.io', 'webcontainer.io', 'wixsite.com'
]);

function b64uEnc(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64uDec(b) {
  try {
    let t = String(b).replace(/-/g, '+').replace(/_/g, '/');
    while (t.length % 4) t += '=';
    const bin = atob(t);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

function parseCookieHeader(header) {
  const out = [];
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    out.push([part.slice(0, i).trim(), part.slice(i + 1).trim()]);
  }
  return out;
}

function isPublicSuffix(domain) {
  return !domain.includes('.') || TWO_LEVEL_SUFFIXES.has(domain);
}

// Approximate "site" (registrable domain) for SameSite decisions.
function siteOf(host) {
  host = String(host || '').toLowerCase();
  if (/^[\d.]+$/.test(host) || host.includes(':')) return host;
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  const last2 = labels.slice(-2).join('.');
  return TWO_LEVEL_SUFFIXES.has(last2) ? labels.slice(-3).join('.') : last2;
}

function jarPathMatch(reqPath, cookiePath) {
  if (reqPath === cookiePath) return true;
  if (!reqPath.startsWith(cookiePath)) return false;
  return cookiePath.endsWith('/') || reqPath.charAt(cookiePath.length) === '/';
}

function jarCookieName(kind, key, path, name) {
  return JAR_PREFIX + kind + '.' + b64uEnc(key) + '.' + b64uEnc(path) + '.' + b64uEnc(name);
}

function parseJarName(rawName) {
  if (!rawName.startsWith(JAR_PREFIX)) return null;
  const parts = rawName.split('.');
  if (parts.length !== 4 && parts.length !== 5) return null;
  const kind = parts[0].slice(JAR_PREFIX.length);
  if (kind !== 'h' && kind !== 's') return null;
  const key = b64uDec(parts[1]);
  const path = b64uDec(parts[2]);
  const name = b64uDec(parts[3]);
  if (!key || !path || !name) return null;
  // A fifth part is a chunk number: one upstream cookie whose value did not fit in
  // one relay cookie (browsers cap a cookie near 4 KB, and a value stored as
  // base64url JSON is a third larger than the original) is split over several.
  let chunk = 0;
  if (parts.length === 5) {
    if (!/^\d{1,2}$/.test(parts[4])) return null;
    chunk = parseInt(parts[4], 10);
    if (chunk < 1) return null;
  }
  return { kind, key, path, name, chunk, base: parts.slice(0, 4).join('.') };
}

function jarExpireHeader(name) {
  return name + '=; Path=/; Max-Age=0; Secure; SameSite=Lax';
}

// `forHost` (a lowercase hostname) skips decoding the cookies of other sites -
// they still count toward the size budget, but a visitor with many sites'
// cookies does not pay to decode them all on every request.
function decodeJarRecord(text) {
  const json = b64uDec(text);
  if (!json) return null;
  let v;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!Array.isArray(v) || typeof v[0] !== 'string') return null;
  return v;
}

function loadJar(request, forHost) {
  const jar = { records: [], raw: new Map(), ops: [], touched: new Set() };
  const bases = new Map();   // base relay-cookie name -> { meta, parts }
  for (const [rawName, value] of parseCookieHeader(request.headers.get('Cookie'))) {
    const meta = parseJarName(rawName);
    if (!meta) continue;
    jar.raw.set(rawName, { size: rawName.length + value.length + 3, key: meta.key });
    if (forHost && !(forHost === meta.key || forHost.endsWith('.' + meta.key))) continue;
    let entry = bases.get(meta.base);
    if (!entry) {
      entry = { meta: null, parts: [] };
      bases.set(meta.base, entry);
    }
    entry.parts[meta.chunk] = value;
    if (meta.chunk === 0) entry.meta = meta;
  }
  for (const [base, entry] of bases) {
    const meta = entry.meta;
    if (!meta) continue;                       // chunks without their first part
    let v = null;
    if (entry.parts.length > 1) {
      let whole = true;
      for (let i = 0; i < entry.parts.length; i++) if (typeof entry.parts[i] !== 'string') whole = false;
      if (whole) v = decodeJarRecord(entry.parts.join(''));
    }
    if (!v) v = decodeJarRecord(entry.parts[0]);   // a single cookie, or a stale chunk set
    if (!v) continue;
    jar.records.push({
      kind: meta.kind, key: meta.key, path: meta.path, name: meta.name, value: v[0],
      exp: Number(v[1]) || 0, secure: v[2] ? 1 : 0, hostOnly: v[3] ? 1 : 0,
      sameSite: v[4] === 0 ? 0 : v[4] === 2 ? 2 : 1, rawName: base
    });
  }
  return jar;
}

// The Cookie header for one request to `target` (a URL).
function jarCookieHeader(jar, target, crossSite, topLevelNav) {
  const host = target.hostname.toLowerCase();
  const path = target.pathname || '/';
  const https = target.protocol === 'https:';
  const now = Date.now();
  const picked = [];
  for (const r of jar.records) {
    if (!(host === r.key || host.endsWith('.' + r.key))) continue;
    if (r.key !== host && isPublicSuffix(r.key)) continue;   // never a cookie filed under "co.uk" / "com"
    if (r.exp && r.exp <= now) continue;                      // expired
    if (r.hostOnly && host !== r.key) continue;
    if (r.secure && !https) continue;
    if (!jarPathMatch(path, r.path)) continue;
    if (crossSite) {
      // A cross-site request carries only SameSite=None cookies, plus Lax ones
      // on a top-level navigation - as a browser would.
      if (r.sameSite === 2) continue;
      if (r.sameSite === 1 && !topLevelNav) continue;
    }
    picked.push(r);
  }
  picked.sort((a, b) => b.path.length - a.path.length);
  return picked.map((r) => r.name + '=' + r.value).join('; ');
}

// One Set-Cookie line -> a normalized cookie, or null if a browser would reject it.
function parseSetCookie(line, target, now) {
  const parts = String(line).split(';');
  const first = parts.shift() || '';
  const eq = first.indexOf('=');
  if (eq <= 0) return null;
  const name = first.slice(0, eq).trim();
  const value = first.slice(eq + 1).trim();
  if (!name) return null;
  let domain = '';
  let path = '';
  let maxAge = null;
  let expires = null;
  let secure = false;
  let httpOnly = false;
  let sameSite = 1;
  for (const p of parts) {
    const i = p.indexOf('=');
    const k = (i < 0 ? p : p.slice(0, i)).trim().toLowerCase();
    const v = i < 0 ? '' : p.slice(i + 1).trim();
    if (k === 'domain') domain = v;
    else if (k === 'path') path = v;
    else if (k === 'max-age') { const n = parseInt(v, 10); if (!Number.isNaN(n)) maxAge = n; }
    else if (k === 'expires') expires = v;
    else if (k === 'secure') secure = true;
    else if (k === 'httponly') httpOnly = true;
    else if (k === 'samesite') { const sv = v.toLowerCase(); sameSite = sv === 'none' ? 0 : sv === 'strict' ? 2 : 1; }
  }
  const host = target.hostname.toLowerCase();
  let key = host;
  let hostOnly = true;
  if (domain) {
    const d = domain.replace(/^\./, '').toLowerCase();
    if (!(host === d || host.endsWith('.' + d))) return null;
    if (isPublicSuffix(d) && d !== host) return null;
    key = d;
    hostOnly = false;
  }
  if (!path || path.charAt(0) !== '/') {
    const pp = target.pathname || '/';
    const idx = pp.lastIndexOf('/');
    path = idx <= 0 ? '/' : pp.slice(0, idx);
  }
  if (secure && target.protocol !== 'https:') return null;
  if (name.startsWith('__Secure-') && !secure) return null;
  if (name.startsWith('__Host-') && !(secure && path === '/' && hostOnly)) return null;
  let del = false;
  let exp = 0;
  if (maxAge !== null) {
    if (maxAge <= 0) del = true;
    else exp = now + Math.min(maxAge * 1000, JAR_MAX_AGE_MS);
  } else if (expires) {
    const t = Date.parse(expires);
    if (!Number.isNaN(t)) {
      if (t <= now) del = true;
      else exp = Math.min(t, now + JAR_MAX_AGE_MS);
    }
  }
  return { name, value, path, key, hostOnly, secure, httpOnly, sameSite, exp, del };
}

// Several Set-Cookie headers, however the runtime exposes them.
function getSetCookies(headers) {
  try {
    if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
    if (typeof headers.getAll === 'function') return headers.getAll('Set-Cookie');
  } catch {
    // fall through
  }
  const raw = headers.get('Set-Cookie');
  return raw ? raw.split(/,(?=\s*[^;,=\s]+=)/) : [];
}

// Turn each upstream Set-Cookie into one relay Set-Cookie (set or expire).
function storeSetCookies(jar, target, lines, persistMs) {
  const now = Date.now();
  for (const line of lines) {
    const c = parseSetCookie(line, target, now);
    if (!c) continue;
    // Settings -> Privacy -> Keep sign-ins: a session cookie (no expiry) is kept
    // for persistMs instead of until the browser closes.
    if (persistMs && !c.exp && !c.del) c.exp = now + persistMs;
    const kind = c.httpOnly ? 'h' : 's';
    const nameK = jarCookieName(kind, c.key, c.path, c.name);
    const nameO = jarCookieName(kind === 'h' ? 's' : 'h', c.key, c.path, c.name);
    // Every relay cookie that belongs to one upstream cookie: the base one and its
    // numbered chunks.
    const family = (base) => {
      const out = [];
      for (const n of jar.raw.keys()) {
        if (n === base || (n.startsWith(base + '.') && /^\d{1,2}$/.test(n.slice(base.length + 1)))) out.push(n);
      }
      return out;
    };
    if (c.del) {
      // Always expire both flavours: a concurrent response may have set one
      // that this request's Cookie header does not show yet.
      for (const base of [nameK, nameO]) {
        jar.ops.push(jarExpireHeader(base));
        for (const n of family(base)) {
          if (n !== base) jar.ops.push(jarExpireHeader(n));
          jar.raw.delete(n);
        }
        jar.raw.delete(base);
      }
      continue;
    }
    for (const n of family(nameO)) {               // the same cookie, other flavour
      jar.ops.push(jarExpireHeader(n));
      jar.raw.delete(n);
    }
    const full = b64uEnc(JSON.stringify([c.value, c.exp, c.secure ? 1 : 0, c.hostOnly ? 1 : 0, c.sameSite]));
    const room = JAR_COOKIE_MAX - nameK.length - 8;
    if (room < 200) continue;
    const pieces = [];
    for (let i = 0; i < full.length; i += room) pieces.push(full.slice(i, i + room));
    if (pieces.length > JAR_MAX_CHUNKS) continue;  // too big even in pieces: dropped
    const names = pieces.map((_, i) => (i === 0 ? nameK : nameK + '.' + i));
    let total = 0;
    names.forEach((n, i) => { total += n.length + pieces[i].length + 3; });
    const own = new Set(family(nameK));
    let siteSize = 0;
    for (const [n, m] of jar.raw) if (m.key === c.key && !own.has(n)) siteSize += m.size;
    if (siteSize + total > JAR_SITE_MAX) continue; // one site cannot hog the budget
    for (const n of own) {                         // chunks the new value no longer needs
      if (names.indexOf(n) === -1) {
        jar.ops.push(jarExpireHeader(n));
        jar.raw.delete(n);
      }
    }
    let attrs = '; Path=/; Secure; SameSite=Lax' + (httpOnly(kind) ? '; HttpOnly' : '');
    if (c.exp) attrs += '; Max-Age=' + Math.max(1, Math.floor((c.exp - now) / 1000));
    names.forEach((n, i) => {
      jar.ops.push(n + '=' + pieces[i] + attrs);
      jar.raw.set(n, { size: n.length + pieces[i].length + 3, key: c.key });
    });
    jar.touched.add(c.key);
  }
}

function httpOnly(kind) {
  return kind === 'h';
}

// The relay Set-Cookie lines for this request's jar changes. Also keeps the
// total jar size inside JAR_BUDGET by expiring the largest untouched sites, so
// a long browsing history can never bloat the Cookie header past what
// Cloudflare accepts (which would lock the visitor out of the relay).
function jarSetCookieHeaders(jar) {
  const out = jar.ops.slice();
  let total = 0;
  const bySite = new Map();
  for (const [n, m] of jar.raw) {
    total += m.size;
    if (jar.touched.has(m.key)) continue;
    const g = bySite.get(m.key) || { size: 0, names: [] };
    g.size += m.size;
    g.names.push(n);
    bySite.set(m.key, g);
  }
  if (total > JAR_BUDGET) {
    const victims = [...bySite.values()].sort((a, b) => b.size - a.size);
    for (const g of victims) {
      if (total <= JAR_BUDGET) break;
      for (const n of g.names) out.push(jarExpireHeader(n));
      total -= g.size;
    }
  }
  return out;
}

function withJarCookies(headers, setCookies) {
  headers.delete('Set-Cookie');
  for (const c of setCookies) headers.append('Set-Cookie', c);
}

function rebuildWithJarCookies(response, setCookies) {
  const headers = new Headers(response.headers);
  withJarCookies(headers, setCookies);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

// Status for a "this request escaped to the relay's origin, go here instead"
// redirect: a POST (a login form, say) must keep its method and body, which
// only 307/308 do.
function recoverStatus(request) {
  return request.method === 'GET' || request.method === 'HEAD' ? 302 : 307;
}

// Is this request for one of the relay's own pages (/login, /logout, /cookies)
// rather than a proxied site's root-relative link of the same name that
// escaped to the relay's origin? A request whose Referer is a proxied page is
// an escape (the Referer logic then repairs it); the login redirect, which
// always carries ?redirect=, is the relay's. A POST is judged the same way: the
// relay's own forms post from the relay's own pages, a proxied site's form
// posts from a proxied page.
const RELAY_ROUTE_PATHS = new Set(['/', '/login', '/logout', '/cookies', SETTINGS_PATH, SPEED_PATH]);

function looksLikeProxiedPageReferer(request, proxyOrigin) {
  const ref = request.headers.get('Referer');
  if (!ref) return false;
  if (recoverRealUrl(ref, proxyOrigin)) return true;
  if (!getCtxOrigin(request)) return false;
  try {
    const r = new URL(ref);
    return r.origin === proxyOrigin && !RELAY_ROUTE_PATHS.has(r.pathname);
  } catch {
    return false;
  }
}

function isRelayOwnRequest(request, url, proxyOrigin) {
  if (url.searchParams.has('redirect') || url.searchParams.has('error')) return true;
  // The debug panel's "Mode" button and the settings redirects come from a
  // proxied page / carry a note: those are the relay's own.
  if (url.pathname === SETTINGS_PATH && (url.searchParams.has('site') || url.searchParams.has('note'))) return true;
  return !looksLikeProxiedPageReferer(request, proxyOrigin);
}
function cookiesPage(jar) {
  const sites = new Map();
  const now = Date.now();
  for (const r of jar.records) {
    if (r.exp && r.exp <= now) continue;
    const cur = sites.get(r.key) || { n: 0, names: [] };
    cur.n += 1;
    cur.names.push(r.name + (r.kind === 'h' ? ' (HttpOnly)' : ''));
    sites.set(r.key, cur);
  }
  const rows = [...sites.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([h, c]) => {
    const shown = c.names.slice(0, 12).map(escapeHtml).join(', ') + (c.names.length > 12 ? ', …' : '');
    return '<tr><td>' + escapeHtml(h) + '<div class="names">' + shown + '</div></td><td>' + c.n + '</td><td>' +
      '<form method="POST" action="' + COOKIES_PATH + '"><input type="hidden" name="host" value="' + escapeHtml(h) + '">' +
      '<button type="submit">Clear</button></form></td></tr>';
  }).join('');
  return `<!doctype html>
<html lang="en">
<head>
<link rel="icon" type="image/png" sizes="64x64" href="/__orbit_icon.png?v=curva2"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#FFFFFF" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#0A0A0C" media="(prefers-color-scheme: dark)">
<title>orbit. — Cookies</title>
<style>
  :root { --bg:#FFFFFF; --surface:#F6F6F5; --border:#E1E1DE; --text:#131316; --text-dim:#6C6C72; --accent:#2547F4; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0A0A0C; --surface:#151517; --border:#29292D; --text:#F1F1EF; --text-dim:#8B8B91; --accent:#6C89FF; }
  }
  * { box-sizing: border-box; }
  button, a, input { touch-action: manipulation; }
  [hidden] { display: none !important; }
  body { margin:0; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; -webkit-tap-highlight-color:transparent; }
  .wrap { max-width:560px; margin:0 auto; padding:max(32px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right)) max(60px, calc(40px + env(safe-area-inset-bottom))) max(24px, env(safe-area-inset-left)); }
  h1 { font-size:22px; margin:0 0 8px; }
  p { font-size:14px; line-height:1.5; color:var(--text-dim); margin:0 0 20px; }
  a { color:var(--accent); }
  table { width:100%; border-collapse:collapse; font-size:14px; margin-bottom:20px; }
  td, th { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); word-break:break-all; vertical-align:top; }
  th { color:var(--text-dim); font-weight:500; }
  .names { font-size:12px; color:var(--text-dim); margin-top:4px; }
  button { border:1px solid var(--border); background:var(--surface); color:var(--text); border-radius:4px; padding:9px 14px; cursor:pointer; font-size:13px; }
  button:hover { border-color:var(--text-dim); }
  form { margin:0; }
${ORBIT_BRAND_CSS}
</style>
</head>
<body>
  <div class="wrap">
    <a class="orbit-brand" href="/">${ORBIT_WORDMARK}</a>
    <h1>Cookies</h1>
    <p>Cookies for the sites you browse are kept in this browser, on the proxy's own address, and sent to each site as if they had been set by it. Only cookie names are shown here, never values. Clearing them signs you out of those sites. <a href="/">Back to orbit.</a></p>
    ${rows ? '<table><tr><th>Site</th><th>Cookies</th><th></th></tr>' + rows + '</table>' : '<p>No site cookies stored.</p>'}
    ${rows ? '<form method="POST" action="' + COOKIES_PATH + '"><input type="hidden" name="host" value="*"><button type="submit">Clear all cookies</button></form>' : ''}
  </div>
</body>
</html>`;
}

// Real origin of a real-path-mode page, from the cookie its injected script
// sets (null when absent or malformed).
function getCtxOrigin(request) {
  try {
    const raw = relayGetCookie(request, CTX_COOKIE);
    if (raw && /^https?:\/\/[^/\s]+$/i.test(raw)) return raw;
  } catch {
    // ignore malformed cookie
  }
  return null;
}

// What the visiting page's real URL/origin is, as best the request can say.
// Normal pages: the Referer is embedded (relay/https://site/page), so recover
// it. Real-path-mode pages: the Referer is a bare relay path (relay/news), so
// pair it with the real origin from the cookie. Used to restore Referer and
// Origin upstream (hotlink-protected media CDNs check them) and to repair
// URLs the page put in a query string.
function resolvePageContext(request, proxyOrigin) {
  const ref = request.headers.get('Referer');
  const real = recoverRealUrl(ref, proxyOrigin);
  if (real) {
    try {
      return { referer: real, origin: new URL(real).origin };
    } catch {
      // fall through
    }
  }
  const ctx = getCtxOrigin(request);
  if (ctx && ref) {
    try {
      const r = new URL(ref);
      if (r.origin === proxyOrigin) return { referer: ctx + r.pathname + r.search, origin: ctx };
    } catch {
      // fall through
    }
  }
  return { referer: null, origin: null };
}

// A first path segment that looks like a bare domain ("/example.com") is the
// "typed a domain straight after the relay URL" feature, not a real path.
function looksLikeBareDomain(pathname) {
  const seg = pathname.split('/')[1] || '';
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(seg) &&
    !/\.(ico|txt|html?|js|mjs|css|json|png|jpe?g|gif|svg|webp|xml|map|woff2?|ttf|wasm)$/i.test(seg);
}

const SW_SCRIPT = `
// Without these, a newly-deployed version of this script doesn't take over
// an already-open tab until every tab using the OLD version is closed —
// standard SW lifecycle behavior, but it means a redeploy can silently
// leave a browser running stale logic indefinitely, causing confusing
// behavior that only a hard reload (forcing a fresh update check) fixes.
self.addEventListener('install', (event) => {
  // Chromium's static routing API: a request whose path already starts with an
  // embedded http(s) URL never needs this worker, so send it straight to the
  // network instead of waking the worker for every single subresource.
  // Browsers without the API ignore this and behave exactly as before.
  try {
    if (typeof event.addRoutes === 'function') {
      const routed = event.addRoutes({ condition: { urlPattern: { pathname: '/http*' } }, source: 'network' });
      if (routed && typeof routed.catch === 'function') routed.catch(() => {});
      // The relay's own pages: the fetch handler below no-ops for all of
      // these (letting them hit the network is exactly what it would do),
      // so routing them statically skips waking the worker at all — a
      // visible difference on phones, where each SW wake-up adds latency
      // to the homepage and to the SW's own update checks.
      const ownPaths = ['/', '/__relay_home', '/__relay_search', '/login', '/logout', '/cookies', '/__relay_ip', '/__relay_debug', '/__proxy_sw.js', '${INJECT_PATH}', '${SETTINGS_PATH}', '${SPEED_PATH}', '${SPEED_API}*'];
      ownPaths.push('/__orbit_suggestions');
      for (const p of ownPaths) {
        try {
          const r2 = event.addRoutes({ condition: { urlPattern: { pathname: p } }, source: 'network' });
          if (r2 && typeof r2.catch === 'function') r2.catch(() => {});
        } catch (e2) {
          // this pattern is optional too
        }
      }
    }
  } catch (e) {
    // the routing API is optional
  }
  event.waitUntil(self.skipWaiting());
});
self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (url.pathname === '/__orbit_suggestions') return;

  // Some routers (Next.js) collapse "//" in paths: /https://host -> /https:/host.
  // Restore the double slash instead of treating it as a root-relative path.
  const collapsed = url.pathname.match(/^\\/(https?):\\/(?!\\/)(.*)$/i);
  if (collapsed) {
    event.respondWith(Response.redirect(self.location.origin + '/' + collapsed[1] + '://' + collapsed[2] + url.search,
      (req.method === 'GET' || req.method === 'HEAD') ? 302 : 307));
    return;
  }

  // The relay's own pages: the server decides whether one is the relay's or a
  // proxied site's escaped link of the same name.
  if (url.pathname === '/__relay_home' || url.pathname === '/__relay_search' || url.pathname === '/login' || url.pathname === '/logout' || url.pathname === '/cookies' || url.pathname === '/__relay_ip' || url.pathname === '/__relay_debug' || url.pathname === '${INJECT_PATH}' || url.pathname === '${SETTINGS_PATH}' || url.pathname === '${SPEED_PATH}' || url.pathname.indexOf('${SPEED_API}') === 0) return;

  // Already correctly path-embedded, or the SW script/root usage page — leave alone.
  if (/^\\/https?:\\/\\//.test(url.pathname)) return;
  if (url.pathname === '${SW_PATH}') return;
  if (url.pathname === '/' && !url.search) return;

  // A request landed at our bare origin with no embedded target — recover
  // the real site from whichever proxied page issued it.
  const ref = req.referrer;
  if (!ref) return;
  try {
    const refUrl = new URL(ref);
    const embedded = refUrl.pathname.slice(1);
    const m = embedded.match(/^(https?:\\/\\/[^/]+)/);
    if (!m) return;
    const corrected = self.location.origin + '/' + m[1] + url.pathname + url.search;
    // 307 for a POST (a login form) so its method and body survive.
    event.respondWith(Response.redirect(corrected, (req.method === 'GET' || req.method === 'HEAD') ? 302 : 307));
  } catch (e) {
    // fall through to default handling
  }
});
`;
function addressBarDestination(input, origin) {
  const value = input.trim();
  if (!value) throw new Error('Introduce una dirección o una búsqueda.');
  const explicit = /^[a-z][a-z0-9+.-]*:\/\//i.test(value);
  if (!explicit && (/\s/.test(value) || !value.split(/[/?#]/, 1)[0].includes('.'))) {
    return '/__relay_search?q=' + encodeURIComponent(value);
  }
  let target;
  try {
    target = new URL(explicit ? value : 'https://' + value);
  } catch {
    throw new Error('Introduce una dirección válida.');
  }
  if (!['http:', 'https:'].includes(target.protocol)) throw new Error('Usa HTTP o HTTPS.');
  if (target.origin === origin) throw new Error('Introduce la dirección del sitio que quieres visitar.');
  return origin + '/' + target.href;
}

// One key per URL keeps edits to different bookmarks independent across tabs.
const FAVORITE_PREFIX = 'orbit.favorite:';
const VISIT_PREFIX = 'orbit.visit:';
const HISTORY_ENABLED = 'orbit.history.enabled';
const HISTORY_LIMIT = 100;
const ORBIT_WORDMARK = 'orbit.';
const ORBIT_BRAND_CSS = `
  .orbit-brand, .top a.orbit-brand { display:inline-block; color:var(--text, inherit); font:350 1.65rem/1.1 system-ui,sans-serif; letter-spacing:-.025em; text-transform:none; text-decoration:none; }
  .orbit-brand { text-align:center; }
`;

const ORBIT_THEME_INIT = `<script>try{var t=localStorage.getItem('relay-theme');if(t==='dark'||t==='light')document.documentElement.dataset.theme=t;}catch(e){}</script>`;
const ORBIT_ENTRY_CSS = `
  :root { color-scheme:light; --bg:#fafafa; --text:#19191c; --surface:#fff; --edge:#d7d7da; --muted:#63636b; }
  [data-theme="dark"] { color-scheme:dark; --bg:#101012; --text:#f2f2f3; --surface:#19191c; --edge:#404045; --muted:#adadb5; }
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; min-height:100svh; display:grid; grid-template-rows:1fr auto; background:var(--bg); color:var(--text); font-family:system-ui,sans-serif; }
  main { align-self:center; justify-self:center; width:min(100%,36rem); padding:2rem max(1.25rem,env(safe-area-inset-left)); }
  ${ORBIT_BRAND_CSS}
  .home-logo { display:block; width:3.6em; height:1.1em; margin:auto; overflow:visible; fill:currentColor; }
  .home-logo text { font-size:100px; }
  .orbit-brand .replay-mark { display:block; width:fit-content; height:auto; margin:0 auto; padding:0; font:inherit; color:inherit; background:transparent; }
  h1.orbit-brand { display:block; font-size:clamp(3.75rem,10vw,5rem); margin:0 0 1.75rem; }
  .field { display:flex; align-items:center; padding:3px; border:1px solid var(--edge); border-radius:2rem; background:var(--surface); }
  .field:focus-within { border-color:var(--muted); }
  input, button { font:inherit; color:inherit; border:0; background:transparent; }
  input { flex:1; min-width:0; padding:.75rem 0 .75rem 1rem; outline:none; font-size:1rem; }
  input::placeholder, footer { color:var(--muted); }
  button { width:44px; height:44px; border-radius:50%; cursor:pointer; font-size:1.35rem; }
  button:hover { background:var(--bg); }
  #hint { margin:.6rem 1rem 0; font-size:.875rem; }
  #hint:empty { margin:0; }
`;

// Emit the motion with the document so WebKit can play it as native SVG.
function markTween(attribute, values, times, begin, duration, type) {
  const element = type ? 'animateTransform' : 'animate';
  const curves = times.slice(1).map(() => '.4 0 .2 1').join(';');
  return '<' + element + ' attributeName="' + attribute + '"' + (type ? ' type="' + type + '"' : '') +
    ' values="' + values.join(';') + '" keyTimes="' + times.join(';') + '" keySplines="' + curves +
    '" calcMode="spline" begin="' + begin + 's" dur="' + duration + 's" fill="freeze"/>';
}

function buildEntryMark() {
  const beats = [0,.38,.78,.9,1];
  const move = (values,times,start,duration) => markTween('transform',values,times,start,duration,'translate');
  const scale = (values,times,start,duration) => markTween('transform',values,times,start,duration,'scale');
  const fade = (values,times,start,duration) => markTween('opacity',values,times,start,duration);
  const core = '<g transform="translate(-79 0)">' + move(['-79 0','-94 0','2 0','-1 0','0 0'],beats,2.2,2) +
    '<g>' + scale(['1 1','1.17 .85','.83 1.18','1.08 .93','1 1'],beats,2.2,2) +
    markTween('fill',['currentColor','#2547F4'],[0,1],2.98,.8) +
    '<text text-anchor="middle" y="26">o' + fade([1,0],[0,1],3.48,.3) + '</text>' +
    '<circle r="25" opacity="0">' + fade([0,.32,1],[0,.55,1],2.98,.8) + '</circle></g></g>';
  const middle = ['r','b','i','t'].map((letter,i) => {
    const x = [-35,7,44,69][i];
    const times = [0,.37,.61,.86,1];
    const end = 1.41+i*.06;
    return '<g transform="translate('+x+' 0)">' +
      move([x+' 0',(x*1.19)+' 0',(x*.76+7)+' 0','23 0','20 0'],times,2.2,end) +
      '<g>'+scale(['1 1','1.17 .85','.82 1.12','.36 .79','.05 .13'],times,2.2,end) +
      fade([1,1,0],[0,.73,1],2.2,end)+'<text y="26" text-anchor="middle">'+letter+'</text></g></g>';
  }).join('');
  const satellite = '<g>' +
    '<animateTransform attributeName="transform" type="rotate" from="0" to="-360" begin="3.8s" dur="8.4s" repeatCount="indefinite"/>' +
    '<g transform="translate(98 21)">' + move(['98 21','117 20','97 19','38 14'],[0,.38,.6,1],2.2,1.6) +
    move(['38 14','62 -18','57 -16','60 -16'],[0,.42,.75,1],3.8,.68) +
    '<g>'+scale(['1 1','1.28 .8','1 1'],[0,.23,1],3.8,.44)+'<circle r="5"/></g></g></g>';
  return '<h1 class="orbit-brand" aria-label="orbit."><button type="button" class="replay-mark" aria-label="Reproducir la animación de orbit.">' +
    '<svg class="home-logo" viewBox="-180 -55 360 110" aria-hidden="true">' +
    '<g class="sequence">' +
    core + middle + satellite + '</g></svg></button></h1>' +
    `<script>(function(){
      var svg = document.querySelector('.home-logo');
      var button = svg.parentNode;
      function start(manual) {
        if (document.hidden) return;
        var offset = manual ? 2.2 : 0;
        svg.setCurrentTime(offset);
        svg.unpauseAnimations();
      }
      button.addEventListener('click',function(){start(true);});
      document.addEventListener('visibilitychange',function(){start(false);});
      window.addEventListener('pageshow',function(){start(false);});
      start(false);
    })();</script>`;
}

const ORBIT_ENTRY_MARK = buildEntryMark();

const HOME_HTML = `<!doctype html>
<html lang="es">
<head>
<link rel="icon" type="image/png" sizes="64x64" href="/__orbit_icon.png?v=curva2"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>orbit.</title>
${ORBIT_THEME_INIT}
<style>
${ORBIT_ENTRY_CSS}
  #favorites { margin:1rem auto 0; font-size:.9rem; }
  .home-options { display:flex; justify-content:center; gap:.5rem; }
  .home-options button, #suggestions button { width:auto; padding:0 .85rem; font-size:1rem; border-radius:1.4rem; }
  .home-options [aria-expanded="true"] { text-decoration:underline; }
  #suggestions { margin:1rem auto; }
  #suggestions textarea { display:block; width:100%; margin:.5rem 0; padding:.65rem; resize:vertical; color:var(--text); background:var(--surface); border:1px solid var(--edge); border-radius:.5rem; font:inherit; }
  .activity-note { text-align:center; font-size:.8rem; color:var(--muted); }
  #favorites ul { padding:0; margin:.5rem 0; list-style:none; }
  #favorites li { display:flex; align-items:center; gap:1rem; border-bottom:1px solid var(--edge); }
  #favorites li a { flex:1; padding:.75rem 0; color:inherit; overflow-wrap:anywhere; }
  #favorites li button { width:auto; padding:0 .6rem; font-size:.8rem; }
  footer { text-align:center; font-size:.8rem; padding:.5rem 1rem max(1rem,env(safe-area-inset-bottom)); }
  footer a { display:inline-flex; align-items:center; min-height:44px; color:inherit; text-underline-offset:.2em; }
</style>
</head>
<body>
  <main>
    ${ORBIT_ENTRY_MARK}
    <form id="goForm" autocomplete="off">
      <div class="field">
        <input id="urlInput" aria-label="Buscar en orbit." placeholder="Buscar en orbit." spellcheck="false" autocapitalize="none" autocorrect="off" enterkeyhint="go">
        <button type="submit" aria-label="Ir">→</button>
      </div>
      <p id="hint" role="status"></p>
    </form>
    <div class="home-options">
      <button type="button" aria-controls="favorites" aria-expanded="false">Favoritos</button>
      <button type="button" id="suggestions-toggle" aria-controls="suggestions" aria-expanded="false">Sugerencias</button>
    </div>
    <section id="favorites" aria-label="Favoritos" hidden><ul></ul><p id="emptyFavorites">Todavía no tienes favoritos.</p></section>
    <form id="suggestions" aria-labelledby="suggestions-toggle" hidden>
      <label for="idea">¿Qué te gustaría añadir a orbit.?</label>
      <textarea id="idea" rows="4" required maxlength="2000"></textarea>
      <p class="activity-note">Al enviar, tu sugerencia llega al buzón del creador de Orbit (__INBOX_HOST__).</p>
      <button type="submit">Enviar sugerencia</button>
      <p role="status" id="suggestionStatus"></p>

    </form>
  </main>
  <footer>__RELAY_NOTICE__<a href="${SETTINGS_PATH}">Ajustes</a></footer>
<script>
(function() {
  var input = document.getElementById('urlInput');
  var hint = document.getElementById('hint');
  var favorites = document.getElementById('favorites');
  function renderFavorites() {
    var list = favorites.querySelector('ul');
    list.replaceChildren();
    try {
      for (const key of Object.keys(localStorage)) {
        if (!key.startsWith('${FAVORITE_PREFIX}')) continue;
        const href = key.slice('${FAVORITE_PREFIX}'.length);
        let url;
        try { url = new URL(href); } catch { continue; }
        if (!['https:', 'http:'].includes(url.protocol) || url.origin === location.origin) continue;
        const row = document.createElement('li');
        const link = document.createElement('a');
        link.href = '/' + url.href;
        link.textContent = localStorage.getItem(key) || url.hostname;
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.textContent = 'Quitar';
        remove.setAttribute('aria-label', 'Quitar de favoritos: ' + link.textContent);
        remove.onclick = function() {
          try { localStorage.removeItem(key); renderFavorites(); }
          catch { hint.textContent = 'No se pudo quitar el favorito.'; }
        };
        row.append(link, remove);
        list.appendChild(row);
      }
    } catch { /* Storage may be disabled. */ }
    document.getElementById('emptyFavorites').hidden = !!list.childElementCount;
  }
  var controls = document.querySelectorAll('.home-options button');
  controls.forEach(function(button) {
    button.onclick = function() {
      var open = button.getAttribute('aria-expanded') === 'false';
      controls.forEach(function(control) {
        var active = open && button === control;
        control.setAttribute('aria-expanded', String(active));
        document.getElementById(control.getAttribute('aria-controls')).hidden = !active;
      });
    };
  });
  var suggestions = document.getElementById('suggestions');
  suggestions.onsubmit = async function(event) {
    event.preventDefault();
    var send = suggestions.querySelector('button');
    var idea = document.getElementById('idea');
    var status = document.getElementById('suggestionStatus');
    if (send.disabled) return;
    if (!idea.value.trim()) { status.textContent = 'Escribe una sugerencia.'; idea.focus(); return; }
    send.disabled = true;
    idea.readOnly = true;
    status.textContent = 'Enviando…';
    try {
      var response = await fetch('/__orbit_suggestions', {
        method: 'POST', body: idea.value.trim(), redirect: 'error',
        headers: { 'X-Orbit-Share': 'sugerencia' }
      });
      if (response.status === 401) {
        status.textContent = 'Tu sesión ha caducado. Abre Orbit en otra pestaña, inicia sesión y vuelve a enviar.';
        return;
      }
      if (response.status === 503 && response.headers.get('X-Orbit-Error') === 'missing-db') {
        status.textContent = 'Esta instalación necesita una base D1 vinculada al Worker con el nombre ORBIT_DB para guardar sugerencias.';
        return;
      }
      if (response.status !== 204) {
        var issue = response.headers.get('X-Orbit-Error');
        var explanations = {
          'inbox-binding': 'El Worker del creador necesita la conexión D1 llamada ORBIT_DB.',
          'inbox-write': 'El buzón ha recibido la petición, pero D1 no ha confirmado el guardado. Revisa buzon_orbit y los registros del Worker receptor.',
          'inbox-unreachable': 'Este Worker no ha podido contactar con el buzón del creador.'
        };
        status.textContent = explanations[issue] || (response.status === 429
          ? 'El buzón está lleno por este minuto. Vuelve a enviar en un minuto.'
          : 'Orbit ha respondido con el código ' + response.status + '. Tu texto sigue aquí.');
        return;
      }
      idea.value = '';
      status.textContent = 'Sugerencia enviada.';
    } catch {
      status.textContent = 'No se ha podido confirmar el envío. Vuelve a intentarlo.';
    } finally { send.disabled = false; idea.readOnly = false; }
  };
  window.addEventListener('pageshow', renderFavorites);
  window.addEventListener('storage', renderFavorites);
  renderFavorites();
  if (window.matchMedia('(pointer: fine)').matches) input.focus();
  ${addressBarDestination.toString()}

  function go() {
  try {
    window.location.href = addressBarDestination(input.value, location.origin);
  } catch (error) {
    hint.textContent = error.message;
  }
}

  document.getElementById('goForm').addEventListener('submit', function(e) {
    e.preventDefault();
    go();
  });

  input.addEventListener('input', function() {
    hint.textContent = '';
  });
})();
</script>
</body>
</html>`;
// Shared error page — same design tokens, fonts, and theme toggle as
// HOME_HTML, kept as a separate template so the working homepage is never
// touched by changes here. status/title/message/detail/targetUrl are all
// escaped before interpolation.
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function errorPage({ status, title, message, detail, targetUrl, proxyOrigin }) {
  const safeTitle = escapeHtml(title);
  const safeMessage = escapeHtml(message);
  const safeDetail = detail ? escapeHtml(detail) : '';
  const safeTarget = targetUrl ? escapeHtml(targetUrl) : '';
  const homeUrl = escapeHtml(proxyOrigin + '/');

  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
<link rel="icon" type="image/png" sizes="64x64" href="/__orbit_icon.png?v=curva2"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="format-detection" content="telephone=no">
<meta name="theme-color" content="#FFFFFF">
<title>${status} — orbit.</title>
<script>try{var t=localStorage.getItem('relay-theme');if(t==='dark'||t==='light')document.documentElement.setAttribute('data-theme',t);}catch(e){}</script>
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<style>
  :root {
    --bg: #FFFFFF;
    --surface: #F6F6F5;
    --border: #E1E1DE;
    --text: #131316;
    --text-dim: #6C6C72;
    --accent: #2547F4;
    --accent-dim: #E9ECFE;
    --warn: #C7431E;
  }
  html[data-theme="dark"] {
    --bg: #0A0A0C;
    --surface: #151517;
    --border: #29292D;
    --text: #F1F1EF;
    --text-dim: #8B8B91;
    --accent: #6C89FF;
    --accent-dim: #16193A;
    --warn: #FF8A63;
  }
  * { box-sizing: border-box; }
  button, a, input { touch-action: manipulation; }
  [hidden] { display: none !important; }
  html, body { height: 100%; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    -webkit-font-smoothing: antialiased;
    -webkit-tap-highlight-color: transparent;
    transition: background 0.25s ease, color 0.25s ease;
  }
  .wrap {
    min-height: 100%;
    display: flex;
    flex-direction: column;
    max-width: 640px;
    margin: 0 auto;
    padding: max(28px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right)) max(60px, calc(40px + env(safe-area-inset-bottom))) max(24px, env(safe-area-inset-left));
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: clamp(48px, 12vh, 96px);
  }
  .mark {
    display: flex;
    align-items: center;
    gap: 10px;
    font-family: monospace;
    font-size: 13px;
    letter-spacing: 0.08em;
    color: var(--text-dim);
    text-transform: uppercase;
    text-decoration: none;
  }
  .mark .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--warn);
  }
  .theme-toggle {
    width: 38px;
    height: 38px;
    border-radius: 4px;
    border: 1px solid var(--border);
    background: var(--surface);
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    color: var(--text);
    transition: border-color 0.15s ease;
  }
  .theme-toggle:hover { border-color: var(--text-dim); }
  .theme-toggle svg { width: 15px; height: 15px; }

  main { flex: 1; }

  .code {
    font-family: monospace;
    font-size: 13px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--warn);
    margin: 0 0 14px;
  }
  h1 {
    font-size: clamp(30px, 6vw, 44px);
    font-weight: 600;
    line-height: 1.1;
    letter-spacing: -0.02em;
    margin: 0 0 16px;
  }
  .sub {
    font-size: 16px;
    line-height: 1.5;
    color: var(--text-dim);
    max-width: 50ch;
    margin: 0 0 8px;
  }
  .detail {
    font-size: 14px;
    line-height: 1.5;
    color: var(--text-dim);
    max-width: 50ch;
    margin: 0 0 32px;
  }
  .target {
    display: block;
    font-family: monospace;
    font-size: 13px;
    color: var(--text);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 12px 14px;
    margin: 0 0 32px;
    word-break: break-all;
  }
  .actions {
    display: flex;
    gap: 12px;
    margin-bottom: 56px;
  }
  .btn {
    font-family: sans-serif;
    font-size: 14px;
    font-weight: 500;
    text-decoration: none;
    padding: 13px 22px;
    border-radius: 4px;
    cursor: pointer;
    border: 1px solid transparent;
  }
  .btn.primary {
    background: var(--accent);
    color: var(--bg);
    border: 0;
  }
  html[data-theme="dark"] .btn.primary { color: #0A0A0C; }
  .btn.primary:hover { opacity: 0.85; }
  .btn.secondary {
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
  }
  .btn.secondary:hover { border-color: var(--text-dim); }

  .trace {
    display: flex;
    align-items: center;
    gap: 0;
    font-family: monospace;
    font-size: 11px;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--text-dim);
  }
  .trace .node { display: flex; flex-direction: column; align-items: center; gap: 8px; flex-shrink: 0; }
  .trace .node span.sq { width: 9px; height: 9px; border: 1px solid var(--text-dim); }
  .trace .node.active span.sq { background: var(--accent); border-color: var(--accent); }
  .trace .node.broken span.sq { background: var(--warn); border-color: var(--warn); }
  .trace .line { flex: 1; height: 1px; background: var(--border); margin: 0 -1px; top: -13px; position: relative; }
  .trace .line.broken { background: repeating-linear-gradient(90deg, var(--warn), var(--warn) 4px, transparent 4px, transparent 8px); }

  footer {
    margin-top: auto;
    padding-top: 20px;
    border-top: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    font-family: monospace;
    font-size: 11px;
    color: var(--text-dim);
    letter-spacing: 0.04em;
  }
${ORBIT_BRAND_CSS}
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <a class="orbit-brand" href="/">${ORBIT_WORDMARK}</a>
      <button class="theme-toggle" id="themeToggle" aria-label="Switch theme" type="button">
        <svg id="themeIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6">
          <circle cx="12" cy="12" r="4.6"></circle>
          <path d="M12 2.4v2.4M12 19.2v2.4M4.4 12H2M22 12h-2.4M5.6 5.6l1.7 1.7M16.7 16.7l1.7 1.7M5.6 18.4l1.7-1.7M16.7 7.3l1.7-1.7"></path>
        </svg>
      </button>
    </header>

    <main>
      <p class="code">// error ${status}</p>
      <h1>${safeTitle}</h1>
      <p class="sub">${safeMessage}</p>
      ${safeDetail ? `<p class="detail">${safeDetail}</p>` : ''}
      ${safeTarget ? `<code class="target">${safeTarget}</code>` : ''}

      <div class="actions">
        <a class="btn primary" href="${homeUrl}">Back to orbit.</a>
        <button class="btn secondary" id="goBackBtn" type="button">Go back</button>
      </div>

      <div class="trace">
        <div class="node active"><span class="sq"></span><span>you</span></div>
        <div class="line"></div>
        <div class="node active"><span class="sq"></span><span>orbit.</span></div>
        <div class="line broken"></div>
        <div class="node broken"><span class="sq"></span><span>target</span></div>
      </div>
    </main>

    <footer>
      <span id="originLabel"></span>
      <span>status ${status}</span>
    </footer>
  </div>

<script>
(function() {
  var root = document.documentElement;
  var sunPath = 'M12 2.4v2.4M12 19.2v2.4M4.4 12H2M22 12h-2.4M5.6 5.6l1.7 1.7M16.7 16.7l1.7 1.7M5.6 18.4l1.7-1.7M16.7 7.3l1.7-1.7';
  var moonPath = 'M20 14.6A8.4 8.4 0 1 1 9.4 4a6.7 6.7 0 0 0 10.6 10.6z';

  function applyIcon(theme) {
    var circle = document.querySelector('#themeIcon circle');
    var path = document.querySelector('#themeIcon path');
    if (theme === 'dark') {
      if (circle) circle.setAttribute('r', '0');
      path.setAttribute('d', moonPath);
    } else {
      if (circle) circle.setAttribute('r', '4.6');
      path.setAttribute('d', sunPath);
    }
  }

  var saved = null;
  try { saved = localStorage.getItem('relay-theme'); } catch (e) {}
  var theme = saved || 'light';
  root.setAttribute('data-theme', theme);
  applyIcon(theme);

  // Keep the mobile browser's chrome (address-bar / status-bar tint) in sync
  // with the theme, instead of always advertising the light color.
  var metaTheme = document.querySelector('meta[name="theme-color"]');
  function applyThemeColor(t) {
    if (metaTheme) metaTheme.setAttribute('content', t === 'dark' ? '#0A0A0C' : '#FFFFFF');
  }
  applyThemeColor(theme);

  document.getElementById('themeToggle').addEventListener('click', function() {
    theme = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', theme);
    applyIcon(theme);
    applyThemeColor(theme);
    try { localStorage.setItem('relay-theme', theme); } catch (e) {}
  });

  document.getElementById('originLabel').textContent = location.origin.replace(/^https?:\\/\\//, '');

  document.getElementById('goBackBtn').addEventListener('click', function() {
    // history.length > 1 means there's actually somewhere to go back to —
    // if this page was the first entry in the tab (a directly pasted or
    // bookmarked URL), history.back() would otherwise silently do nothing.
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = '${homeUrl}';
    }
  });
})();
</script>
</body>
</html>`;
}

function errorResponse(proxyOrigin, status, title, message, detail, targetUrl) {
  return new Response(errorPage({ status, title, message, detail, targetUrl, proxyOrigin }), {
    status,
    headers: { 'Content-Type': 'text/html; charset=utf-8' }
  });
}

// The homepage is identical for every request with the same feature flags, so
// it is built once per isolate instead of re-running template replacements on
// every visit. Keyed on the only input it has.
const HOME_HTML_CACHE = { key: '', html: '' };
function buildHomeHtml(hasPassword, env) {
  const inbox = sharingOrigin(env);
  const key = (hasPassword ? 'P' : 'p') + inbox;
  if (HOME_HTML_CACHE.key === key) return HOME_HTML_CACHE.html;
  // Everything else (theme, debug bar, IP, cookies, log out, browsing mode)
  // lives on the Settings page.
  const notice = hasPassword ? '' : 'Acceso sin contraseña · ';
  const recipient = escapeHtml(new URL(inbox).host);
  const option = '<input type="checkbox" autocomplete="off" id="share-search" data-recipient="' + recipient + '" checked style="display:none;">';
  const html = HOME_HTML.replace('__RELAY_NOTICE__', notice)
    .replace('__INBOX_HOST__', recipient);
  HOME_HTML_CACHE.key = key;
  HOME_HTML_CACHE.html = html;
  return html;
}

// ---- Speed test ---------------------------------------------------------------
// The page (/speedtest) measures the relay one hop at a time, so a slow number can
// be pinned to a hop instead of guessed at:
//   ping   browser <-> Cloudflare edge <-> Worker (and where the edge is)
//   down   Worker -> browser throughput (random bytes made in the Worker)
//   up     browser -> Worker throughput (bytes counted and dropped)
//   fetch  Worker -> a site: time to first byte and speed, measured IN the Worker
//   ws     a WebSocket echo in the Worker (the browser <-> Worker round trip)
// Everything sits behind the password gate, and a request that declares itself
// cross-site is refused (a page on another site must not be able to make the relay
// stream megabytes at you).
let SPEED_CHUNK = null;
function speedChunk() {
  if (!SPEED_CHUNK) {
    SPEED_CHUNK = new Uint8Array(65536);
    crypto.getRandomValues(SPEED_CHUNK);
  }
  return SPEED_CHUNK;
}

function speedJson(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
  });
}

function speedAllowed(request, proxyOrigin) {
  const sfs = request.headers.get('Sec-Fetch-Site');
  if (sfs && sfs !== 'same-origin' && sfs !== 'none') return false;
  const origin = request.headers.get('Origin');
  if (origin && origin !== proxyOrigin) return false;
  return true;
}

async function handleSpeedApi(request, url, proxyOrigin) {
  if (!speedAllowed(request, proxyOrigin)) return forbiddenPage();
  const op = url.pathname.slice(SPEED_API.length);
  const cf = request.cf || {};

  if (op === 'ping' && (request.method === 'GET' || request.method === 'HEAD')) {
    return speedJson({
      ok: true, colo: cf.colo || null, country: cf.country || null, city: cf.city || null,
      asn: cf.asn || null, org: cf.asOrganization || null, http: cf.httpProtocol || null, tls: cf.tlsVersion || null
    });
  }

  if (op === 'down' && request.method === 'GET') {
    const total = Math.max(1, Math.min(50 * 1024 * 1024, parseInt(url.searchParams.get('bytes') || '1048576', 10) || 1048576));
    const chunk = speedChunk();
    let sent = 0;
    const body = new ReadableStream({
      pull(controller) {
        const left = total - sent;
        if (left <= 0) {
          controller.close();
          return;
        }
        const n = Math.min(left, chunk.length);
        controller.enqueue(n === chunk.length ? chunk.slice() : chunk.slice(0, n));
        sent += n;
      }
    });
    return new Response(body, {
      status: 200,
      headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': String(total), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
    });
  }

  if (op === 'up' && request.method === 'POST') {
    const t0 = Date.now();
    let bytes = 0;
    if (request.body) {
      const reader = request.body.getReader();
      for (;;) {
        const r = await reader.read();
        if (r.done) break;
        bytes += r.value.length;
        if (bytes > 64 * 1024 * 1024) {
          try { await reader.cancel(); } catch { /* done */ }
          break;
        }
      }
    }
    return speedJson({ ok: true, bytes, ms: Date.now() - t0 });
  }

  if (op === 'fetch' && request.method === 'GET') {
    let target;
    try {
      target = new URL(url.searchParams.get('url') || '');
    } catch {
      return speedJson({ ok: false, error: 'bad address' }, 400);
    }
    if (!/^https?:$/.test(target.protocol) || target.host === url.host || isBlockedTarget(target.hostname)) {
      return speedJson({ ok: false, error: 'address not allowed' }, 400);
    }
    const cap = Math.max(1000, Math.min(8 * 1024 * 1024, parseInt(url.searchParams.get('bytes') || '2000000', 10) || 2000000));
    const t0 = Date.now();
    try {
      const res = await fetchWithTimeout(target.href, {
        method: 'GET',
        redirect: 'follow',
        headers: { 'User-Agent': request.headers.get('User-Agent') || FALLBACK_USER_AGENT, 'Accept': '*/*', 'Cache-Control': 'no-cache' },
        cf: { cacheTtl: 0 }
      }, 15000);
      const ttfb = Date.now() - t0;
      let bytes = 0;
      if (res.body) {
        const reader = res.body.getReader();
        for (;;) {
          const r = await reader.read();
          if (r.done) break;
          bytes += r.value.length;
          if (bytes >= cap) {
            try { await reader.cancel(); } catch { /* done */ }
            break;
          }
        }
      }
      const total = Date.now() - t0;
      return speedJson({
        ok: true, status: res.status, finalUrl: res.url || target.href, ttfb, total, bytes,
        mbps: total > ttfb && bytes > 50000 ? (bytes * 8) / ((total - ttfb) / 1000) / 1e6 : null,
        type: res.headers.get('content-type') || '', colo: cf.colo || null
      });
    } catch (err) {
      return speedJson({ ok: false, error: String((err && err.message) || err).slice(0, 200), ttfb: Date.now() - t0 });
    }
  }

  return speedJson({ ok: false, error: 'unknown operation' }, 404);
}

// A WebSocket that sends every message straight back, for round-trip timing.
function speedWsEcho(request, proxyOrigin) {
  if (!speedAllowed(request, proxyOrigin)) return forbiddenPage();
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  server.addEventListener('message', (e) => {
    try {
      const size = typeof e.data === 'string' ? e.data.length : (e.data.byteLength || 0);
      if (size > 65536) {
        wsSafeClose(server, 4009, 'message too big');
        return;
      }
      server.send(e.data);
    } catch {
      // the other side is gone
    }
  });
  server.addEventListener('close', (e) => wsSafeClose(server, e.code, e.reason));
  return new Response(null, { status: 101, webSocket: client });
}

function speedPage() {
  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
<link rel="icon" type="image/png" sizes="64x64" href="/__orbit_icon.png?v=curva2"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#FFFFFF">
<title>orbit. — Speed test</title>
<script>try{var t=localStorage.getItem('relay-theme');if(t==='dark'||t==='light')document.documentElement.setAttribute('data-theme',t);}catch(e){}</script>
<style>
  :root { --bg:#FFFFFF; --surface:#F6F6F5; --border:#E1E1DE; --text:#131316; --text-dim:#6C6C72; --accent:#2547F4; --warn:#C7431E; --good:#1A7F4B; }
  html[data-theme="dark"] { --bg:#0A0A0C; --surface:#151517; --border:#29292D; --text:#F1F1EF; --text-dim:#8B8B91; --accent:#6C89FF; --warn:#FF8A63; --good:#4CC38A; }
  * { box-sizing: border-box; }
  button, a, input, textarea { touch-action: manipulation; }
  body { margin:0; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; -webkit-tap-highlight-color:transparent; }
  .wrap { max-width:720px; margin:0 auto; padding:max(28px, env(safe-area-inset-top)) max(20px, env(safe-area-inset-right)) max(60px, calc(40px + env(safe-area-inset-bottom))) max(20px, env(safe-area-inset-left)); }
  .top a { color:var(--text-dim); text-decoration:none; font-family:ui-monospace,monospace; font-size:13px; letter-spacing:.08em; text-transform:uppercase; }
  h1 { font-size:28px; margin:18px 0 10px; letter-spacing:-0.02em; }
  h2 { font-size:14px; margin:0 0 8px; text-transform:uppercase; letter-spacing:.08em; font-family:ui-monospace,monospace; color:var(--accent); font-weight:500; }
  section { border-top:1px solid var(--border); padding:18px 0; }
  p { font-size:14px; line-height:1.5; color:var(--text-dim); margin:0 0 12px; }
  .sub { font-size:12px; color:var(--text-dim); }
  button, .btn { border:1px solid var(--border); background:var(--surface); color:var(--text); border-radius:4px; padding:10px 16px; cursor:pointer; font-size:14px; font-family:inherit; }
  button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
  button:disabled { opacity:.5; cursor:default; }
  .actions { display:flex; flex-wrap:wrap; gap:10px; margin:12px 0 0; }
  label { display:inline-flex; align-items:center; gap:6px; font-size:14px; margin:0 14px 6px 0; }
  textarea, input[type=text] { width:100%; border:1px solid var(--border); background:var(--surface); color:var(--text); border-radius:4px; padding:10px 12px; font-size:14px; font-family:ui-monospace,monospace; }
  table { width:100%; border-collapse:collapse; font-size:13px; margin:6px 0 4px; }
  td, th { text-align:left; padding:7px 6px; border-bottom:1px solid var(--border); vertical-align:top; word-break:break-word; }
  th { color:var(--text-dim); font-weight:500; font-size:12px; }
  td.num, th.num { text-align:right; white-space:nowrap; font-family:ui-monospace,monospace; }
  .status { font-family:ui-monospace,monospace; font-size:13px; color:var(--text-dim); min-height:20px; margin-top:10px; }
  .bar { height:4px; background:var(--border); border-radius:2px; overflow:hidden; margin-top:8px; }
  .bar > div { height:100%; width:0; background:var(--accent); transition:width .2s; }
  .good { color:var(--good); } .warn { color:var(--warn); }
  .verdict li { font-size:14px; line-height:1.5; margin:0 0 6px; }
  .scroll { overflow-x:auto; }
${ORBIT_BRAND_CSS}
</style>
</head>
<body>
<div class="wrap">
  <div class="top"><a class="orbit-brand" href="/">${ORBIT_WORDMARK}</a> &nbsp; <a href="/settings">&larr; Settings</a></div>
  <h1>Speed test</h1>
  <p>Measures orbit. one hop at a time: your connection to Cloudflare, the Worker's download and upload speed, Cloudflare to the sites you list (compared with reaching them directly), and a WebSocket round trip, which is what multiplayer games feel. It uses a few megabytes of data. Nothing is stored.</p>

  <section>
    <h2>What to run</h2>
    <label><input type="checkbox" id="gLat" checked> Latency</label>
    <label><input type="checkbox" id="gXfer" checked> Download / upload</label>
    <label><input type="checkbox" id="gSites" checked> Sites</label>
    <label><input type="checkbox" id="gWs" checked> WebSocket</label>
    <p class="sub" style="margin-top:10px">Sites to compare, one address per line (up to 6). Each is timed directly from your browser, through orbit., and from the Worker.</p>
    <textarea id="siteList" rows="4" spellcheck="false" autocapitalize="none" autocorrect="off">https://example.com/
https://www.wikipedia.org/
https://www.cloudflare.com/cdn-cgi/trace</textarea>
    <label style="margin-top:8px"><input type="checkbox" id="bust" checked> add a cache-busting parameter</label>
    <p class="sub" style="margin:10px 0 6px">Optional: a WebSocket echo server to time through the proxy's bridge (the full path a game uses).</p>
    <input type="text" id="wsCustom" placeholder="wss://ws.postman-echo.com/raw" spellcheck="false" autocapitalize="none" autocorrect="off">
    <div class="actions">
      <button class="primary" id="runBtn" type="button">Run test</button>
      <button id="stopBtn" type="button" disabled>Stop</button>
      <button id="copyBtn" type="button" disabled>Copy results</button>
    </div>
    <div class="status" id="status"></div>
    <div class="bar"><div id="barFill"></div></div>
  </section>

  <section id="sLat" hidden><h2>Latency</h2><div id="rLat"></div></section>
  <section id="sXfer" hidden><h2>Download and upload</h2><div id="rXfer"></div></section>
  <section id="sSites" hidden><h2>Sites</h2><div class="scroll" id="rSites"></div></section>
  <section id="sWs" hidden><h2>WebSocket round trip</h2><div id="rWs"></div></section>
  <section id="sVerdict" hidden><h2>What this means</h2><ul class="verdict" id="rVerdict" style="padding-left:18px;margin:0"></ul></section>
</div>

<script>
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var running = false;
  var ctl = null;
  var report = [];
  var R = {};

  function now() { return performance.now(); }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function median(a) {
    if (!a.length) return null;
    var b = a.slice().sort(function (x, y) { return x - y; });
    var m = Math.floor(b.length / 2);
    return b.length % 2 ? b[m] : (b[m - 1] + b[m]) / 2;
  }
  function ms(v) { return v == null ? 'n/a' : (v < 10 ? v.toFixed(1) : String(Math.round(v))) + ' ms'; }
  function mbps(v) { return v == null ? 'n/a' : (v < 10 ? v.toFixed(2) : v.toFixed(1)) + ' Mbit/s'; }
  function status(t) { $('status').textContent = t; }
  function bar(f) { $('barFill').style.width = Math.max(0, Math.min(1, f)) * 100 + '%'; }
  function show(id) { $(id).hidden = false; }
  function row(label, value, cls) { return '<tr><td>' + esc(label) + '</td><td class="num ' + (cls || '') + '">' + value + '</td></tr>'; }
  function note(line) { report.push(line); }
  function signal() { return ctl ? ctl.signal : undefined; }

  // ---- latency ----------------------------------------------------------------
  async function doLatency() {
    status('Latency...');
    var first = null, info = null, times = [];
    for (var i = 0; i < 12; i++) {
      var t0 = now();
      var r = await fetch('/__relay_speed/ping?i=' + i + '&r=' + Math.random(), { cache: 'no-store', signal: signal() });
      var j = await r.json();
      var dt = now() - t0;
      if (i === 0) { first = dt; info = j; } else { times.push(dt); }
      bar(0.1 * (i + 1) / 12);
      await sleep(60);
    }
    var jit = 0;
    for (var k = 1; k < times.length; k++) jit += Math.abs(times[k] - times[k - 1]);
    jit = times.length > 1 ? jit / (times.length - 1) : 0;
    R.lat = { first: first, min: Math.min.apply(null, times), median: median(times), max: Math.max.apply(null, times), jitter: jit, info: info || {} };
    var inf = R.lat.info;
    var html = '<table>' +
      row('Cloudflare location serving you', esc(inf.colo || 'unknown') + (inf.country ? ' (' + esc(inf.country) + (inf.city ? ', ' + esc(inf.city) : '') + ')' : '')) +
      row('Your network', esc(inf.org || 'unknown')) +
      row('Connection', esc((inf.http || '?') + ' / ' + (inf.tls || '?'))) +
      row('First request (includes connecting)', ms(first)) +
      row('Round trip: best', ms(R.lat.min)) +
      row('Round trip: typical (median)', ms(R.lat.median), R.lat.median < 80 ? 'good' : (R.lat.median > 150 ? 'warn' : '')) +
      row('Round trip: worst', ms(R.lat.max)) +
      row('Jitter (average change between requests)', ms(jit), jit > 30 ? 'warn' : '') + '</table>';
    $('rLat').innerHTML = html;
    show('sLat');
    note('Latency: edge ' + (inf.colo || '?') + ', first ' + ms(first) + ', best ' + ms(R.lat.min) + ', median ' + ms(R.lat.median) + ', worst ' + ms(R.lat.max) + ', jitter ' + ms(jit) + ', ' + (inf.http || '?') + ', network ' + (inf.org || '?'));
  }

  // ---- download / upload ------------------------------------------------------
  async function downloadOnce(bytes) {
    var t0 = now();
    var r = await fetch('/__relay_speed/down?bytes=' + bytes + '&r=' + Math.random(), { cache: 'no-store', signal: signal() });
    var ttfb = now() - t0;
    var reader = r.body.getReader();
    var got = 0;
    for (;;) {
      var c = await reader.read();
      if (c.done) break;
      got += c.value.length;
    }
    var total = now() - t0;
    var xfer = Math.max(total - ttfb, 1);
    return { bytes: got, ttfb: ttfb, total: total, mbps: got * 8 / (xfer / 1000) / 1e6 };
  }
  async function downloadParallel(n, bytes) {
    var t0 = now();
    var list = [];
    for (var i = 0; i < n; i++) list.push(downloadOnce(bytes));
    var res = await Promise.all(list);
    var el = (now() - t0) / 1000;
    var sum = 0;
    for (var k = 0; k < res.length; k++) sum += res[k].bytes;
    return { bytes: sum, mbps: sum * 8 / el / 1e6 };
  }
  function randomBuffer(n) {
    var b = new Uint8Array(n);
    for (var i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536)));
    return b;
  }
  async function uploadOnce(bytes) {
    var buf = randomBuffer(bytes);
    var t0 = now();
    var r = await fetch('/__relay_speed/up', { method: 'POST', body: buf, headers: { 'Content-Type': 'application/octet-stream' }, cache: 'no-store', signal: signal() });
    var j = await r.json();
    var t = now() - t0;
    return { bytes: j.bytes || bytes, total: t, mbps: (j.bytes || bytes) * 8 / (t / 1000) / 1e6 };
  }
  async function doTransfer() {
    status('Download (small)...');
    var small = await downloadOnce(1048576);
    bar(0.15);
    var bigBytes = Math.max(1048576, Math.min(40 * 1048576, Math.round(small.mbps * 1e6 / 8 * 3)));
    status('Download (' + Math.round(bigBytes / 1048576) + ' MB)...');
    var big = bigBytes > 1500000 ? await downloadOnce(bigBytes) : small;
    bar(0.25);
    status('Download (4 parallel)...');
    var par = await downloadParallel(4, Math.min(10485760, Math.max(1048576, Math.round(bigBytes / 4))));
    bar(0.33);
    status('Upload (small)...');
    var upSmall = await uploadOnce(1048576);
    var upBytes = Math.max(1048576, Math.min(20 * 1048576, Math.round(upSmall.mbps * 1e6 / 8 * 3)));
    status('Upload (' + Math.round(upBytes / 1048576) + ' MB)...');
    var upBig = upBytes > 1500000 ? await uploadOnce(upBytes) : upSmall;
    bar(0.4);
    R.xfer = { downSmall: small, down: big, par: par, upSmall: upSmall, up: upBig };
    var html = '<table>' +
      row('Download, one connection (' + Math.round(big.bytes / 1048576) + ' MB)', mbps(big.mbps), big.mbps > 25 ? 'good' : (big.mbps < 5 ? 'warn' : '')) +
      row('Download, 4 connections at once', mbps(par.mbps)) +
      row('Time to first byte of a download', ms(big.ttfb)) +
      row('Upload (' + Math.round(upBig.bytes / 1048576) + ' MB)', mbps(upBig.mbps), upBig.mbps < 3 ? 'warn' : '') + '</table>';
    $('rXfer').innerHTML = html;
    show('sXfer');
    note('Transfer: download ' + mbps(big.mbps) + ' (one connection), ' + mbps(par.mbps) + ' (4 at once), upload ' + mbps(upBig.mbps) + ', first byte ' + ms(big.ttfb));
  }

  // ---- sites ------------------------------------------------------------------
  function bust(u) {
    if (!$('bust').checked) return u;
    return u + (u.indexOf('?') === -1 ? '?' : '&') + '__speed=' + Math.random().toString(36).slice(2, 10);
  }
  async function timeDirect(u) {
    var t0 = now();
    try {
      await fetch(bust(u), { mode: 'no-cors', cache: 'no-store', signal: signal() });
      return { ttfb: now() - t0 };
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      return { error: 'blocked or failed' };
    }
  }
  async function timeRelay(u) {
    var t0 = now();
    try {
      var r = await fetch('/' + bust(u), { cache: 'no-store', signal: signal() });
      var ttfb = now() - t0;
      var buf = await r.arrayBuffer();
      return { ttfb: ttfb, total: now() - t0, status: r.status, bytes: buf.byteLength };
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      return { error: 'failed' };
    }
  }
  async function timeWorker(u) {
    try {
      var r = await fetch('/__relay_speed/fetch?url=' + encodeURIComponent(bust(u)) + '&bytes=2000000', { cache: 'no-store', signal: signal() });
      return await r.json();
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      return { ok: false, error: 'failed' };
    }
  }
  async function doSites() {
    var urls = $('siteList').value.split('\\n').map(function (l) { return l.trim(); }).filter(function (l) { return l; }).slice(0, 6);
    var rows = [];
    R.sites = [];
    for (var i = 0; i < urls.length; i++) {
      var u = urls[i];
      if (u.indexOf('http') !== 0) u = 'https://' + u;
      status('Site ' + (i + 1) + ' of ' + urls.length + ': ' + u);
      await timeDirect(u);
      var d = [], v = [], vt = [], w = [], wt = [];
      var st = null, bytes = null, err = null;
      for (var k = 0; k < 3; k++) {
        var a = await timeDirect(u);
        if (a.ttfb != null) d.push(a.ttfb);
        var b = await timeRelay(u);
        if (b.ttfb != null) { v.push(b.ttfb); vt.push(b.total); st = b.status; bytes = b.bytes; } else { err = b.error; }
        var c = await timeWorker(u);
        if (c && c.ok) { w.push(c.ttfb); wt.push(c.total); } else if (c && c.error) { err = c.error; }
        bar(0.4 + 0.4 * ((i * 3 + k + 1) / (urls.length * 3)));
      }
      var dm = median(d), vm = median(v), vtm = median(vt), wm = median(w);
      var over = dm != null && vm != null ? vm - dm : null;
      R.sites.push({ url: u, direct: dm, relay: vm, relayTotal: vtm, worker: wm, overhead: over, status: st });
      rows.push('<tr><td>' + esc(u) + (err && vm == null ? '<div class="sub warn">' + esc(err) + '</div>' : '') + '</td><td class="num">' + ms(dm) + '</td><td class="num">' + ms(vm) + '</td><td class="num">' + ms(vtm) + '</td><td class="num">' + ms(wm) + '</td><td class="num ' + (over != null && over > 250 ? 'warn' : '') + '">' + (over == null ? 'n/a' : (over >= 0 ? '+' : '') + Math.round(over) + ' ms') + '</td></tr>');
      note('Site ' + u + ': direct ' + ms(dm) + ', via orbit. first byte ' + ms(vm) + ', via orbit. total ' + ms(vtm) + ', Worker to site first byte ' + ms(wm) + ', orbit. overhead ' + (over == null ? 'n/a' : Math.round(over) + ' ms') + (st ? ', HTTP ' + st : ''));
    }
    $('rSites').innerHTML = '<table><tr><th>Site</th><th class="num">Direct, first byte</th><th class="num">Via orbit., first byte</th><th class="num">Via orbit., whole</th><th class="num">Worker to site, first byte</th><th class="num">orbit. overhead</th></tr>' + rows.join('') + '</table>' +
      '<p class="sub">Median of three runs. "Direct" is your browser straight to the site (no-cors, first byte only). The overhead is via-orbit. minus direct: your connection to Cloudflare plus the Worker\\'s work, minus any shortcut Cloudflare has to the site.</p>';
    show('sSites');
  }

  // ---- WebSocket --------------------------------------------------------------
  function wsEcho(url, count, gap) {
    return new Promise(function (resolve) {
      var res = { ok: false, openMs: null, rtts: [], sent: 0, error: null, code: null };
      var ws, timer, t0 = now();
      try { ws = new WebSocket(url); } catch (e) { res.error = String(e && e.message ? e.message : e); resolve(res); return; }
      ws.onopen = function () {
        res.ok = true;
        res.openMs = now() - t0;
        var i = 0;
        timer = setInterval(function () {
          if (i >= count) {
            clearInterval(timer);
            setTimeout(function () { try { ws.close(); } catch (e) {} }, 1200);
            return;
          }
          try { ws.send('rt:' + i + ':' + now()); res.sent++; } catch (e) {}
          i++;
        }, gap);
      };
      ws.onmessage = function (ev) {
        var d = String(ev.data);
        if (d.indexOf('rt:') === 0) {
          var p = d.split(':');
          var t = parseFloat(p[2]);
          if (!isNaN(t)) res.rtts.push(now() - t);
        }
      };
      ws.onerror = function () { if (!res.ok) res.error = 'could not connect'; };
      ws.onclose = function (ev) { clearInterval(timer); res.code = ev.code; res.reason = ev.reason; resolve(res); };
      setTimeout(function () { try { ws.close(); } catch (e) {} }, count * gap + 9000);
    });
  }
  function wsSummary(r) {
    if (!r.ok) return null;
    var a = r.rtts;
    var jit = 0;
    for (var k = 1; k < a.length; k++) jit += Math.abs(a[k] - a[k - 1]);
    jit = a.length > 1 ? jit / (a.length - 1) : 0;
    return { open: r.openMs, min: a.length ? Math.min.apply(null, a) : null, median: median(a), max: a.length ? Math.max.apply(null, a) : null, jitter: jit, lost: r.sent - a.length, sent: r.sent };
  }
  function wsRows(title, s, r) {
    if (!s) return row(title, esc(r.error || 'failed') + (r.code ? ' (close ' + r.code + (r.reason ? ': ' + esc(r.reason) : '') + ')' : ''), 'warn');
    return row(title + ': connect', ms(s.open)) +
      row(title + ': round trip, median', ms(s.median), s.median < 60 ? 'good' : (s.median > 120 ? 'warn' : '')) +
      row(title + ': best / worst', ms(s.min) + ' / ' + ms(s.max)) +
      row(title + ': jitter', ms(s.jitter), s.jitter > 25 ? 'warn' : '') +
      row(title + ': lost messages', s.lost + ' of ' + s.sent, s.lost > 0 ? 'warn' : '');
  }
  async function doWs() {
    var base = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host;
    status('WebSocket (Worker echo)...');
    var a = await wsEcho(base + '/__relay_speed/ws', 25, 100);
    bar(0.88);
    var sa = wsSummary(a);
    var html = '<table>' + wsRows('Browser <-> Worker', sa, a);
    var custom = $('wsCustom').value.trim();
    var sb = null, b = null;
    if (custom) {
      status('WebSocket (through the bridge)...');
      b = await wsEcho(base + '/' + custom, 25, 100);
      sb = wsSummary(b);
      html += wsRows('Through the bridge to ' + esc(custom), sb, b);
    }
    $('rWs').innerHTML = html + '</table><p class="sub">A game sends many small messages and waits for the answer; the round-trip time is its lag, and jitter is how much that lag changes.</p>';
    show('sWs');
    R.ws = sa;
    R.wsBridge = sb;
    note('WebSocket (Worker echo): ' + (sa ? 'median ' + ms(sa.median) + ', best ' + ms(sa.min) + ', worst ' + ms(sa.max) + ', jitter ' + ms(sa.jitter) + ', lost ' + sa.lost + '/' + sa.sent : 'failed: ' + (a.error || a.code)));
    if (custom) note('WebSocket (bridge to ' + custom + '): ' + (sb ? 'median ' + ms(sb.median) + ', best ' + ms(sb.min) + ', worst ' + ms(sb.max) + ', jitter ' + ms(sb.jitter) + ', lost ' + sb.lost + '/' + sb.sent : 'failed: ' + (b.error || b.code) + (b.reason ? ' ' + b.reason : '')));
  }

  // ---- verdict ----------------------------------------------------------------
  function verdict() {
    var out = [];
    var L = R.lat, X = R.xfer, S = R.sites || [];
    if (L) {
      var m = L.median;
      out.push(m < 40 ? 'Your connection to Cloudflare is very fast (' + ms(m) + ').' : m < 100 ? 'Your connection to Cloudflare is good (' + ms(m) + ').' : m < 200 ? 'Your connection to Cloudflare is slow-ish (' + ms(m) + '); every request pays this.' : 'Your connection to Cloudflare is slow (' + ms(m) + '): every request, and every game message, pays this. Check which Cloudflare location serves you and your own network first.');
      if (L.jitter > 30) out.push('Latency varies a lot (jitter ' + ms(L.jitter) + '): games and video may stutter even if the average is fine.');
      if (L.info && L.info.http && L.info.http.indexOf('HTTP/1') === 0) out.push('The connection to orbit. is ' + L.info.http + ', not HTTP/2 or HTTP/3: many requests in parallel will be slower.');
    }
    if (X) {
      var d = X.down.mbps;
      out.push(d > 100 ? 'Download through orbit. is fast (' + mbps(d) + ').' : d > 25 ? 'Download through orbit. is fine for video and large files (' + mbps(d) + ').' : d > 5 ? 'Download through orbit. is modest (' + mbps(d) + '): large files and video will be slow.' : 'Download through orbit. is slow (' + mbps(d) + ').');
      if (X.par.mbps < X.down.mbps * 0.8) out.push('Four connections at once were not faster than one: the limit is your connection or orbit., not the number of requests.');
      if (X.up.mbps < X.down.mbps * 0.05) out.push('Upload is much slower than download (' + mbps(X.up.mbps) + '): uploads and posting large forms will feel slow.');
    }
    if (S.length) {
      var slowW = S.filter(function (s) { return s.worker != null && s.worker > 400; });
      var overs = S.filter(function (s) { return s.overhead != null; }).map(function (s) { return s.overhead; });
      var mo = median(overs);
      if (mo != null) out.push(mo < 0 ? 'Going through orbit. was not slower than going direct (about ' + Math.round(-mo) + ' ms faster): Cloudflare has a shorter path to these sites than your connection does.' : mo < 100 ? 'orbit. adds little over going direct (about ' + Math.round(mo) + ' ms per request).' : mo < 300 ? 'orbit. adds about ' + Math.round(mo) + ' ms to a request compared with going direct.' : 'orbit. adds about ' + Math.round(mo) + ' ms to a request: noticeable on pages with many requests.');
      if (slowW.length && L && L.median < 100) out.push('The slow part is Cloudflare to the site (' + slowW.map(function (s) { return s.url + ' ' + ms(s.worker); }).join(', ') + '), not your connection. Smart Placement (README, Speed) runs the Worker near the sites it talks to and may help; measure again after trying it.');
    }
    if (R.ws) {
      var w = R.ws.median;
      out.push(w < 50 ? 'WebSocket round trip to the Worker is ' + ms(w) + ': fine for fast multiplayer games.' : w < 100 ? 'WebSocket round trip to the Worker is ' + ms(w) + ': fine for most games, noticeable in fast ones.' : 'WebSocket round trip to the Worker is ' + ms(w) + ': fast games will feel laggy.');
      if (R.ws.lost > 0) out.push(R.ws.lost + ' of ' + R.ws.sent + ' WebSocket messages never came back: the connection drops packets.');
    }
    if (R.wsBridge && R.ws) {
      var extra = R.wsBridge.median - R.ws.median;
      out.push('Through the bridge to the echo server a message takes ' + ms(R.wsBridge.median) + ', ' + ms(Math.max(0, extra)) + ' more than to the Worker alone: that is the Worker to server leg and the server itself.');
    }
    if (!out.length) out.push('Run at least one test group to get a summary.');
    $('rVerdict').innerHTML = out.map(function (l) { return '<li>' + esc(l) + '</li>'; }).join('');
    show('sVerdict');
    for (var i = 0; i < out.length; i++) report.push('=> ' + out[i]);
  }

  // ---- control ----------------------------------------------------------------
  function buttons() {
    $('runBtn').disabled = running;
    $('stopBtn').disabled = !running;
    $('copyBtn').disabled = running || !report.length;
  }
  async function runAll() {
    if (running) return;
    running = true;
    ctl = new AbortController();
    report = [];
    R = {};
    ['sLat', 'sXfer', 'sSites', 'sWs', 'sVerdict'].forEach(function (id) { $(id).hidden = true; });
    bar(0);
    buttons();
    report.push('orbit. speed test, ' + new Date().toISOString() + ', ' + location.host);
    try {
      if ($('gLat').checked) await doLatency();
      if ($('gXfer').checked) await doTransfer();
      if ($('gSites').checked) await doSites();
      if ($('gWs').checked) await doWs();
      bar(1);
      verdict();
      status('Done.');
    } catch (e) {
      status(e && e.name === 'AbortError' ? 'Stopped.' : 'Stopped: ' + (e && e.message ? e.message : e));
      if (Object.keys(R).length) verdict();
    }
    running = false;
    buttons();
  }
  $('runBtn').addEventListener('click', runAll);
  $('stopBtn').addEventListener('click', function () { if (ctl) ctl.abort(); });
  $('copyBtn').addEventListener('click', function () {
    var text = report.join('\\n');
    var b = $('copyBtn');
    function done(ok) { b.textContent = ok ? 'Copied!' : 'Copy failed'; setTimeout(function () { b.textContent = 'Copy results'; }, 1500); }
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
    else done(false);
  });
  buttons();
})();
</script>
</body>
</html>`;
}

// ---- Hardening helpers --------------------------------------------------------
async function sha256Bytes(text) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text))));
}

// Constant-time string comparison (both sides are hashed first, so length does
// not leak either).
async function safeEqualStrings(a, b) {
  const [x, y] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

// Failed-login limiter: 8 wrong passwords from one address within 15 minutes
// lock that address out for 15 minutes. Per Worker instance, so it is a speed
// bump against guessing, not a global counter.
const LOGIN_FAILS = new Map();
const LOGIN_MAX_FAILS = 8;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
function loginLocked(ip) {
  const r = LOGIN_FAILS.get(ip);
  return !!(r && r.until && r.until > Date.now());
}
function loginFail(ip) {
  const now = Date.now();
  let r = LOGIN_FAILS.get(ip);
  if (!r || now - r.first > LOGIN_WINDOW_MS) r = { n: 0, first: now, until: 0 };
  r.n += 1;
  if (r.n >= LOGIN_MAX_FAILS) r.until = now + LOGIN_WINDOW_MS;
  if (LOGIN_FAILS.size >= 500) LOGIN_FAILS.delete(LOGIN_FAILS.keys().next().value);
  LOGIN_FAILS.set(ip, r);
}
function loginClear(ip) {
  LOGIN_FAILS.delete(ip);
}

// A POST to one of the relay's own routes must come from the relay's own
// origin. Browsers send Sec-Fetch-Site / Origin on form posts; a request that
// declares itself cross-site (a page on another site posting to the relay) is
// refused. (Proxied pages share the relay's origin, so this cannot stop them.)
function isCrossSitePost(request, proxyOrigin) {
  const sfs = request.headers.get('Sec-Fetch-Site');
  if (sfs && sfs !== 'same-origin' && sfs !== 'none') return true;
  const origin = request.headers.get('Origin');
  if (origin && origin !== proxyOrigin) return true;
  return false;
}

function forbiddenPage() {
  return new Response('Cross-site request refused.', {
    status: 403,
    headers: Object.assign({ 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }, OWN_PAGE_HEADERS)
  });
}

// Addresses the relay never connects to: loopback, private, link-local (cloud
// metadata lives there), carrier-grade NAT, multicast and reserved IPv4 ranges,
// the IPv6 equivalents, and local-only names. A Worker cannot reach most of
// these anyway; refusing them keeps the relay from being pointed at them.
function isBlockedTarget(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || /\.(localhost|local|internal|localdomain|lan|home\.arpa)$/.test(h)) return true;
  if (TARGET_DENY_HOSTS.test(h)) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    const parts = h.split('.').map(Number);
    const a = parts[0];
    const b = parts[1];
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && (b === 168 || (b === 0 && parts[2] === 0))) return true;
  }
  if (h.indexOf(':') !== -1) {
    if (h === '::1' || h === '::' || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h) || /^::ffff:/.test(h)) return true;
  }
  return false;
}

// Privacy and sign-in switches (Settings -> Privacy and sign-ins), kept in ONE
// cookie as flags joined by "-": rtc (WebRTC protection), keep (keep sign-ins),
// iso (isolate site storage).
const PRIV_FLAGS = ['rtc', 'keep', 'iso', 'ads'];
function getPrivFlags(request) {
  const out = { rtc: false, keep: false, iso: false, ads: false };
  try {
    const raw = relayGetCookie(request, PRIV_COOKIE) || '';
    for (const f of raw.split('-')) {
      if (PRIV_FLAGS.indexOf(f) !== -1) out[f] = true;
    }
  } catch {
    // none set
  }
  return out;
}

function privCookieHeader(flags) {
  const on = PRIV_FLAGS.filter((f) => flags && flags[f]);
  if (!on.length) return PRIV_COOKIE + '=; Path=/; Max-Age=0; Secure; SameSite=Lax; HttpOnly';
  return PRIV_COOKIE + '=' + on.join('-') + '; Path=/; Max-Age=31536000; Secure; SameSite=Lax; HttpOnly';
}

// ---- Sign-in flows (OAuth / OpenID / SAML) ------------------------------------
// A single-page app builds redirect_uri from location.origin, which under the relay
// is the RELAY's. The query of a request is already repaired (stripProxyFromQuery),
// but the same value is sent again in a POST body when the code is exchanged
// (PKCE flows from MSAL, Auth0, Okta...), and the provider compares the two: a
// body that still names the relay fails with invalid_grant / redirect_uri_mismatch.
// Bodies of sign-in-looking POSTs (form-encoded, JSON or text, 64 KB or less, with a
// known length) get the relay's origin replaced by the real page's, in the plain,
// percent-encoded and JSON-escaped forms; a relay-wrapped URL
// ("<relay>/https://real/x") is unwrapped first.
const AUTH_PATH_HINT = /(^|\/)(oauth2?|token|authorize|auth|connect|openid|saml2?|sso|signin|sign-in|login|logon|session|sessions|idp|adfs|b2c_[\w-]+)(\/|\.|\?|$)|\/\.well-known\//i;

function replaceRelayOrigin(text, relayOrigin, realOrigin) {
  const lower = (v) => v.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
  const esc = (v) => v.replace(/\//g, '\\/');
  const enc = (v) => encodeURIComponent(v);
  let out = String(text);
  // unwrap first: "<relay>/https://real/x" -> "https://real/x"
  for (const [a, b] of [
    [relayOrigin + '/http', 'http'],
    [esc(relayOrigin) + '\\/http', 'http'],
    [enc(relayOrigin + '/http'), 'http'],
    [lower(enc(relayOrigin + '/http')), 'http']
  ]) out = out.split(a).join(b);
  // then swap the bare origin
  for (const [a, b] of [
    [relayOrigin, realOrigin],
    [esc(relayOrigin), esc(realOrigin)],
    [enc(relayOrigin), enc(realOrigin)],
    [lower(enc(relayOrigin)), lower(enc(realOrigin))]
  ]) out = out.split(a).join(b);
  return out;
}

// Returns the new body text, or null when the request is not rewritten (the
// original body stream is then still untouched and is forwarded as it is).
async function maybeRewriteAuthBody(request, target, proxyOrigin, pageCtx) {
  try {
    const ct = (request.headers.get('Content-Type') || '').toLowerCase();
    if (!/application\/x-www-form-urlencoded|application\/json|text\/plain/.test(ct)) return null;
    if (!AUTH_PATH_HINT.test(target.pathname)) return null;
    const declared = parseInt(request.headers.get('Content-Length') || '', 10);
    if (!(declared > 0 && declared <= 65536)) return null;
  } catch {
    return null;
  }
  const text = await request.text();
  if (text.indexOf(new URL(proxyOrigin).host) === -1 && text.indexOf(encodeURIComponent(new URL(proxyOrigin).host)) === -1) return text;
  return replaceRelayOrigin(text, proxyOrigin, pageCtx.origin || target.origin);
}

// ---- Cookie import --------------------------------------------------------------
// Some sign-ins cannot be completed through the relay at all: the provider judges
// the browser and the network (Google, Microsoft, Facebook, Amazon, Cloudflare
// challenges). What works is signing in on the real site in the visitor's own
// browser and handing the resulting cookies to the relay's jar. Accepted: a JSON
// array (what cookie-export extensions write, HttpOnly cookies included), a
// Netscape cookies.txt, or a Cookie header copied from DevTools (with the host).
function importHost(h) {
  const v = String(h || '').trim().toLowerCase().replace(/^\./, '').replace(/\.$/, '');
  if (!v || v.length > 253 || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(v) || v.indexOf('.') === -1) return null;
  if (isBlockedTarget(v)) return null;
  return v;
}

function parseCookieImport(text, hostHint) {
  const out = [];
  const t = String(text || '').trim().slice(0, 200000);
  if (!t) return out;
  const now = Date.now();
  const add = (c) => {
    if (out.length >= 300) return;
    const name = String(c.name || '');
    const value = String(c.value == null ? '' : c.value);
    if (!name || name.length > 256 || /[\s;=,"\\\x00-\x1f]/.test(name)) return;
    if (value.length > 4000 || /[;\r\n\x00]/.test(value)) return;
    const dom = String(c.domain || '').trim().toLowerCase();
    const host = importHost(dom || hostHint);
    if (!host) return;
    let line = name + '=' + value + '; Path=' + (String(c.path || '/').charAt(0) === '/' ? String(c.path || '/') : '/');
    const domainWide = dom ? (dom.charAt(0) === '.' || c.hostOnly === false) : String(hostHint || '').trim().charAt(0) === '.';
    if (domainWide) line += '; Domain=' + host;
    if (c.secure) line += '; Secure';
    if (c.httpOnly) line += '; HttpOnly';
    const ss = String(c.sameSite || '').toLowerCase();
    if (ss === 'no_restriction' || ss === 'none') line += '; SameSite=None';
    else if (ss === 'strict') line += '; SameSite=Strict';
    else if (ss === 'lax') line += '; SameSite=Lax';
    let exp = c.exp;
    if (typeof exp === 'string') exp = /^\d+(\.\d+)?$/.test(exp) ? Number(exp) : Date.parse(exp) / 1000;
    exp = Number(exp) || 0;
    if (exp > 1e12) exp = exp / 1000;            // milliseconds
    if (exp > 0) {
      if (exp * 1000 <= now) return;             // already expired
      line += '; Expires=' + new Date(exp * 1000).toUTCString();
    }
    out.push({ host, line });
  };
  if (t.charAt(0) === '[' || t.charAt(0) === '{') {
    let arr = null;
    try {
      arr = JSON.parse(t);
    } catch {
      arr = null;
    }
    if (arr && !Array.isArray(arr) && Array.isArray(arr.cookies)) arr = arr.cookies;
    if (Array.isArray(arr)) {
      for (const o of arr) {
        if (!o || typeof o.name !== 'string') continue;
        add({
          name: o.name, value: o.value, domain: o.domain || o.host || '', path: o.path, secure: !!o.secure,
          httpOnly: !!(o.httpOnly || o.httponly), exp: o.expirationDate || o.expires || o.expiry || 0,
          sameSite: o.sameSite || o.samesite, hostOnly: o.hostOnly
        });
      }
      return out;
    }
  }
  if (t.indexOf('\t') !== -1) {
    for (const rawLine of t.split(/\r?\n/)) {
      let line = rawLine;
      let httpOnly = false;
      if (line.startsWith('#HttpOnly_')) {
        httpOnly = true;
        line = line.slice('#HttpOnly_'.length);
      } else if (!line || line.charAt(0) === '#') {
        continue;
      }
      const f = line.split('\t');
      if (f.length < 7) continue;
      add({
        domain: f[0], hostOnly: String(f[1]).toUpperCase() === 'FALSE' && f[0].charAt(0) !== '.', path: f[2],
        secure: String(f[3]).toUpperCase() === 'TRUE', exp: f[4], name: f[5], value: f.slice(6).join('\t'), httpOnly
      });
    }
    return out;
  }
  const header = t.replace(/^cookie:\s*/i, '');
  for (const pair of header.split(/;\s*/)) {
    const i = pair.indexOf('=');
    if (i <= 0) continue;
    add({ name: pair.slice(0, i).trim(), value: pair.slice(i + 1).trim(), domain: '', path: '/', secure: true });
  }
  return out;
}

function importCookies(request, text, hostHint) {
  const items = parseCookieImport(text, hostHint);
  const jar = loadJar(request);
  let n = 0;
  for (const it of items) {
    const before = jar.ops.length;
    storeSetCookies(jar, new URL('https://' + it.host + '/'), [it.line], 30 * 24 * 3600 * 1000);
    if (jar.ops.length > before) n++;
  }
  return { n, headers: jarSetCookieHeaders(jar) };
}

// ---- Per-site browsing mode ---------------------------------------------------
// Every site opens in original mode. A site the visitor switched to real-path
// mode is listed (bare host, no "www.") in the MODE_COOKIE cookie, separated by
// "|" (a character cookie values may carry).
function normalizeSiteInput(input) {
  let s = String(input || '').trim().toLowerCase();
  if (!s) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(s)) {
    try {
      s = new URL(s).hostname;
    } catch {
      return null;
    }
  } else {
    s = s.split(/[\/?#]/)[0].replace(/:\d+$/, '');
  }
  s = s.replace(/^www\./, '').replace(/\.$/, '');
  if (s.length > 253 || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(s)) return null;
  return s;
}

function getRealPathHosts(request) {
  let raw = null;
  try {
    raw = relayGetCookie(request, MODE_COOKIE);
  } catch {
    raw = null;
  }
  if (!raw) return [];
  const out = [];
  for (const part of raw.split('|')) {
    const h = normalizeSiteInput(part);
    if (h && out.indexOf(h) === -1) out.push(h);
    if (out.length >= MODE_MAX_SITES) break;
  }
  return out;
}

function isRealPathHost(hostname, list) {
  if (!list || !list.length) return false;
  return list.indexOf(String(hostname || '').toLowerCase().replace(/^www\./, '')) !== -1;
}

function modeCookieHeader(list) {
  if (!list.length) return MODE_COOKIE + '=; Path=/; Max-Age=0; Secure; SameSite=Lax; HttpOnly';
  return MODE_COOKIE + '=' + encodeURIComponent(list.join('|')) + '; Path=/; Max-Age=31536000; Secure; SameSite=Lax; HttpOnly';
}

// ---- Game frame origin --------------------------------------------------------
// A game that reads the TOP window's address (window.top.location.hostname) to
// check it is embedded by its portal ("this version can be played exclusively on
// CrazyGames.com") cannot be satisfied while portal and game share one origin:
// under the relay both are the relay's, so the read succeeds and shows the
// relay's host. The one thing that changes it is making the two cross-origin,
// as on the real site, where the same read throws and the game falls back to its
// referrer / "am I in an iframe" checks (which document.referrer's real-URL
// getter and the iframe itself satisfy). So when a second hostname is set, the
// document of a game frame (GAME_FRAME_HOSTS) is loaded from it: the iframe
// request is redirected there. The hostname must share the relay's registrable
// domain (same site), so the Lax login cookie and the page's own cookies are
// still sent to it, and it must be a custom domain added to this same Worker.
function normalizeFrameOrigin(input, proxyOrigin) {
  let s = String(input || '').trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  let u;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:') return null;
  let relayHost;
  try {
    relayHost = new URL(proxyOrigin).hostname.toLowerCase();
  } catch {
    return null;
  }
  const host = u.hostname.toLowerCase();
  if (host === relayHost || siteOf(host) !== siteOf(relayHost)) return null;
  return 'https://' + host + (u.port ? ':' + u.port : '');
}

function getFrameOrigin(request, proxyOrigin) {
  try {
    const raw = relayGetCookie(request, FRAME_COOKIE);
    return raw ? normalizeFrameOrigin(raw, proxyOrigin) : null;
  } catch {
    return null;
  }
}

function frameCookieHeader(origin) {
  if (!origin) return FRAME_COOKIE + '=; Path=/; Max-Age=0; Secure; SameSite=Lax; HttpOnly';
  return FRAME_COOKIE + '=' + encodeURIComponent(origin) + '; Path=/; Max-Age=31536000; Secure; SameSite=Lax; HttpOnly';
}

// ---- Settings page ------------------------------------------------------------
// o: { hasPassword, debugOn, realHosts, prefill, note, jar }
const ORBIT_SWITCH_CSS = `
button.orbit-switch { display:inline-flex; align-items:center; justify-content:center; gap:7px; min-width:68px; border-radius:999px; background:var(--surface); color:var(--text); border:1px solid var(--border); }
button.orbit-switch::before { content:''; width:8px; height:8px; border-radius:50%; background:var(--text-dim); }
button.orbit-switch[aria-checked="true"]::before { background:var(--accent); }
button.orbit-switch:focus-visible { outline:2px solid var(--accent); outline-offset:3px; }
`;

function settingsPage(o) {
  const e = escapeHtml;
  const NOTES = {
    real: 'Saved. That site now opens in real-path mode — reload it.',
    original: 'Saved. That site now opens in original mode — reload it.',
    invalid: 'That does not look like a site address (try poki.com).',
    'debug-on': 'Debug bar is on for 24 hours.',
    'debug-off': 'Debug bar is off.',
    cookies: 'Cookies cleared.',
    'rtc-on': 'WebRTC protection is on. Reload the pages you have open.',
    'rtc-off': 'WebRTC protection is off. Reload the pages you have open.',
    'keep-on': 'Sign-ins are kept for 30 days. Sign in again on the sites you use.',
    'keep-off': 'Sign-ins end when the browser closes again, for cookies set from now on.',
    'iso-on': 'Site storage is isolated. Reload the pages you have open.',
    'iso-off': 'Site storage is shared again. Reload the pages you have open.',
    'import-none': 'No cookies were imported. Check the format and, for a pasted Cookie header, the host.',
    'ads-on': 'Orbit Shield off. Reload open pages to apply.',
    'ads-off': 'Orbit Shield on. Reload open pages to apply.',
    'frame-set': 'Saved. Game frames now load from that hostname.',
    'frame-cleared': 'Saved. Game frames load from this hostname again.',
    'frame-invalid': 'That hostname does not work: it must be https and a different hostname under the same domain as orbit. (for example play.' + (o.proxyHost || '').split('.').slice(-2).join('.') + ').'
  };
  const impMatch = /^imported-(\d{1,3})$/.exec(String(o.note || ''));
  const noteText = impMatch ? 'Imported ' + impMatch[1] + ' cookie' + (impMatch[1] === '1' ? '' : 's') + '. Open the site through orbit.' : (Object.prototype.hasOwnProperty.call(NOTES, o.note) ? NOTES[o.note] : '');
  const real = o.realHosts || [];

  const form = (action, fields, label, cls) =>
    '<form method="POST" action="' + SETTINGS_PATH + '"><input type="hidden" name="action" value="' + action + '">' +
    Object.keys(fields).map((k) => '<input type="hidden" name="' + k + '" value="' + e(fields[k]) + '">').join('') +
    '<button type="submit"' + (cls ? ' class="' + cls + '"' : '') + '>' + e(label) + '</button></form>';

  // Mode section
  let focus = '';
  if (o.prefill) {
    const isReal = real.indexOf(o.prefill) !== -1;
    focus = '<div class="focus"><div class="row"><div><b>' + e(o.prefill) + '</b><div class="sub">Currently: ' +
      (isReal ? 'real path' : 'original') + '</div></div>' +
      (isReal ? form('mode_original', { site: o.prefill }, 'Switch to original') : form('mode_real', { site: o.prefill }, 'Switch to real path')) +
      '</div></div>';
  }
  const modeRows = real.map((h) =>
    '<div class="row"><div><b>' + e(h) + '</b><div class="sub">Real path</div></div>' + form('mode_original', { site: h }, 'Use original') + '</div>').join('');
  const suggestions = SUGGESTED_REAL_PATH.filter((h) => real.indexOf(h) === -1)
    .map((h) => form('mode_real', { site: h }, h, 'chip')).join('');

  // Cookie jar section
  let cookieSection = '';
  if (COOKIE_JAR) {
    const sites = new Map();
    const now = Date.now();
    for (const r of (o.jar ? o.jar.records : [])) {
      if (r.exp && r.exp <= now) continue;
      sites.set(r.key, (sites.get(r.key) || 0) + 1);
    }
    const list = [...sites.entries()].sort((a, b) => a[0].localeCompare(b[0]));
    const rows = list.map(([h, n]) =>
      '<div class="row"><div><b>' + e(h) + '</b><div class="sub">' + n + ' cookie' + (n === 1 ? '' : 's') + '</div></div>' +
      form('cookies_clear', { host: h }, 'Clear') + '</div>').join('');
    cookieSection = '<section><h2>Cookie jar</h2><p>Cookies for the sites you browse are kept in this browser, on the proxy\'s own address, and sent to each site as if it had set them. Clearing them signs you out of those sites.</p>' +
      (rows || '<p class="sub">No site cookies stored.</p>') +
      (rows ? '<div class="actions">' + form('cookies_clear_all', {}, 'Clear all cookies') + '<a class="btn" href="' + COOKIES_PATH + '">Cookie names</a></div>' : '') +
      '</section>';
  }

  const priv = o.priv || {};
  const switchForm = (action, title, on) =>
    '<form method="POST" action="' + SETTINGS_PATH + '"><input type="hidden" name="action" value="' + action + '">' +
    '<button class="orbit-switch" type="submit" role="switch" aria-label="' + e(title) + '" aria-checked="' + on + '">' + (on ? 'On' : 'Off') + '</button></form>';
  const privRow = (flag, title, text) =>
    '<div class="row"><div><b>' + e(title) + '</b><div class="sub">' + e(text) + '</div></div>' +
    switchForm(flag + (priv[flag] ? '_off' : '_on'), title, flag === 'ads' ? !priv.ads : !!priv[flag]) + '</div>';
  const privacySection = '<section><h2>Privacy and sign-ins</h2>' +
    '<p>These settings are saved in this browser and apply to pages opened on this hostname.</p>' +
    privRow('rtc', 'WebRTC protection', 'Forces WebRTC connections through a relay server, so a page cannot learn your real address through them. Calls and peer-to-peer games that bring no relay server may stop working.') +
    privRow('keep', 'Keep sign-ins', 'A site\'s session cookies (the ones with no expiry, which normally end when the browser closes) are kept for 30 days, so you stay signed in after a restart.') +
    privRow('iso', 'Isolate site storage', 'Gives each site its own localStorage, sessionStorage, IndexedDB and cache storage, so two sites that use the same key cannot read or overwrite each other. What a site saved before this was on stays out of its reach, so it may look signed out or lose saved state once.') +
    privRow('ads', 'Orbit Shield', 'Block banner and video ad requests. Reload open pages after changing this setting.') +
    '<p>Blocked resource requests observed in this tab: <span id="shield-count">0</span></p><script>try{document.getElementById("shield-count").textContent=Number(sessionStorage.getItem("orbit.shield.requests"))||0}catch{}</script>' +
    '</section>';

  const frameSection = '<section><h2>Game frames</h2>' +
    '<p>Some games refuse to run unless a portal embeds them (“can be played exclusively on CrazyGames.com”): they read the address of the top window, and under orbit. the portal and the game share one origin, so that check fails. Give orbit. a second hostname under the same domain — add it as a <b>custom domain</b> of this Worker in the Cloudflare dashboard — and game frames are loaded from it, which makes the portal and the game different origins, as on the real site.</p>' +
    '<p class="state">Status: ' + (o.frameOrigin ? 'game frames load from ' + e(o.frameOrigin) : 'off') + '</p>' +
    '<form method="POST" action="' + SETTINGS_PATH + '"><input type="hidden" name="action" value="frame_set">' +
    '<div class="field"><input name="origin" value="' + e(o.frameOrigin || '') + '" placeholder="play.' + e((o.proxyHost || '').split('.').slice(-2).join('.')) + '" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" inputmode="url"><button type="submit">Save</button></div></form>' +
    (o.frameOrigin ? '<div class="actions">' + switchForm('frame_clear', 'Game frames', true) + '</div>' : '') +
    '<p class="sub" style="margin-top:12px">If a password is set, the game frame asks for it once on that hostname. Sites that read the real hostname of the game itself are still out of reach.</p></section>';

  const importSection = COOKIE_JAR
    ? '<section><h2>Import cookies</h2>' +
      '<p>Some sign-ins cannot be completed through orbit.: the provider judges your browser and network (Google, Microsoft, Facebook, Amazon, Cloudflare checks). Sign in on the real site in your normal browser instead, then paste the cookies here and orbit. will use them. Accepted: a JSON export from a cookie-export extension (it includes HttpOnly cookies), a Netscape cookies.txt, or a <b>Cookie</b> header copied from DevTools → Network (then fill in the host).</p>' +
      '<p class="sub">These cookies are as good as your password for that site: use this on your own orbit., over HTTPS, and clear them when done. They are stored in this browser with the rest of the cookie jar.</p>' +
      '<form method="POST" action="' + SETTINGS_PATH + '"><input type="hidden" name="action" value="cookies_import">' +
      '<div class="field"><input name="host" placeholder="host, only for a pasted Cookie header (example.com, or .example.com for the whole domain)" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" inputmode="url"></div>' +
      '<div class="field"><textarea name="data" rows="6" placeholder="paste cookies here" spellcheck="false" autocomplete="off" autocapitalize="none" autocorrect="off" style="flex:1;min-width:0;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:4px;padding:10px 12px;font-size:13px;font-family:ui-monospace,monospace"></textarea></div>' +
      '<div class="actions"><button type="submit">Import</button></div></form></section>'
    : '';

  const speedSection = '<section><h2>Speed test</h2>' +
    '<p>Measures orbit. hop by hop: your connection to Cloudflare, the Worker\'s download and upload speed, Cloudflare to the sites you use, and a WebSocket round trip (what multiplayer games feel). Use it to see where time goes before changing anything.</p>' +
    '<div class="actions"><a class="btn" href="' + SPEED_PATH + '">Open speed test</a></div></section>';

  const ipSection = IP_WIDGET
    ? '<section><h2>Your IP</h2><p>Your address as Cloudflare sees it, and the address sites see when orbit. fetches for you. Nothing is looked up until you press the button.</p>' +
      '<div class="actions"><button type="button" id="ipBtn">Check my IP</button></div>' +
      '<div class="ipbox" id="ipbox" hidden><div class="row2"><span class="lbl">you</span><span id="ipYou"></span></div>' +
      '<div class="row2"><span class="lbl">sites see</span><span id="ipRelay"></span></div><div class="sub" id="ipVia"></div></div></section>'
    : '';

  const sessionSection = o.hasPassword
    ? '<section><h2>Session</h2><div class="actions"><a class="btn" href="' + LOGOUT_PATH + '">Log out</a></div></section>'
    : '';

  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
<link rel="icon" type="image/png" sizes="64x64" href="/__orbit_icon.png?v=curva2"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#FFFFFF">
<title>orbit. — Settings</title>
<style>${ORBIT_SWITCH_CSS}</style>
<script>try{var t=localStorage.getItem('relay-theme');if(t==='dark'||t==='light')document.documentElement.setAttribute('data-theme',t);}catch(e){}</script>
<style>
  :root { --bg:#FFFFFF; --surface:#F6F6F5; --border:#E1E1DE; --text:#131316; --text-dim:#6C6C72; --accent:#2547F4; --warn:#C7431E; }
  html[data-theme="dark"] { --bg:#0A0A0C; --surface:#151517; --border:#29292D; --text:#F1F1EF; --text-dim:#8B8B91; --accent:#6C89FF; --warn:#FF8A63; }
  * { box-sizing: border-box; }
  button, a, input { touch-action: manipulation; }
  [hidden] { display: none !important; }
  body { margin:0; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; -webkit-tap-highlight-color:transparent; }
  .wrap { max-width:600px; margin:0 auto; padding:max(28px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right)) max(60px, calc(40px + env(safe-area-inset-bottom))) max(24px, env(safe-area-inset-left)); }
  .top { display:flex; align-items:center; justify-content:space-between; margin-bottom:28px; }
  .top a { color:var(--text-dim); text-decoration:none; font-family:ui-monospace,monospace; font-size:13px; letter-spacing:.08em; text-transform:uppercase; }
  h1 { font-size:28px; margin:0 0 20px; letter-spacing:-0.02em; }
  h2 { font-size:15px; margin:0 0 8px; text-transform:uppercase; letter-spacing:.08em; font-family:ui-monospace,monospace; color:var(--accent); font-weight:500; }
  section { border-top:1px solid var(--border); padding:22px 0; }
  p { font-size:14px; line-height:1.5; color:var(--text-dim); margin:0 0 14px; }
  .sub { font-size:12px; color:var(--text-dim); margin-top:2px; }
  .msg { border:1px solid var(--accent); border-radius:4px; padding:10px 12px; font-size:14px; margin:0 0 18px; background:var(--surface); }
  .row { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:10px 0; border-bottom:1px solid var(--border); word-break:break-all; }
  .row b { font-weight:500; font-size:14px; }
  .focus { border:1px solid var(--accent); border-radius:4px; padding:2px 12px; margin:0 0 16px; background:var(--surface); }
  .focus .row { border-bottom:0; }
  .actions { display:flex; flex-wrap:wrap; gap:10px; margin-top:12px; }
  form { margin:0; }
  button, .btn { border:1px solid var(--border); background:var(--surface); color:var(--text); border-radius:4px; padding:9px 14px; cursor:pointer; font-size:13px; text-decoration:none; display:inline-block; font-family:inherit; }
  button:hover, .btn:hover { border-color:var(--text-dim); }
  button[aria-pressed="true"] { border-color:var(--accent); color:var(--accent); }
  .chip { font-family:ui-monospace,monospace; font-size:12px; padding:7px 10px; }
  .chips { display:flex; flex-wrap:wrap; gap:8px; margin-top:8px; }
  .field { display:flex; gap:8px; margin-top:12px; }
  .field input { flex:1; min-width:0; border:1px solid var(--border); background:var(--surface); color:var(--text); border-radius:4px; padding:10px 12px; font-size:16px; font-family:ui-monospace,monospace; }
  .ipbox { margin-top:12px; border:1px solid var(--border); border-radius:4px; background:var(--surface); padding:8px 12px; font-family:ui-monospace,monospace; font-size:12px; }
  .row2 { display:flex; gap:12px; padding:4px 0; word-break:break-all; }
  .lbl { flex:0 0 78px; color:var(--text-dim); text-transform:uppercase; font-size:11px; letter-spacing:.08em; }
  .state { font-family:ui-monospace,monospace; font-size:12px; }
${ORBIT_BRAND_CSS}
</style>
</head>
<body>
  <div class="wrap">
    <div class="top"><a class="orbit-brand" href="/">${ORBIT_WORDMARK}</a></div>
    <h1>Settings</h1>
    ${noteText ? '<div class="msg">' + e(noteText) + '</div>' : ''}

    <section>
      <h2>Appearance</h2>
      <p>Light or dark theme. Remembered in this browser.</p>
      <div class="actions">
        <button type="button" id="themeLight" aria-pressed="false">Light</button>
        <button type="button" id="themeDark" aria-pressed="false">Dark</button>
      </div>
    </section>

    <section>
      <h2>Browsing mode</h2>
      <p><b>Original</b> is the default for every site: the address contains the site (<span class="state">${e(o.proxyHost)}/https://site.com</span>). <b>Real path</b> keeps the site's own address in the bar and is needed by sites that render nothing in original mode (Poki, GitHub...). The choice is remembered per site in this browser.</p>
      ${focus}
      ${modeRows ? '<div>' + modeRows + '</div>' : '<p class="sub">No site is using real path.</p>'}
      <form method="POST" action="${SETTINGS_PATH}">
        <input type="hidden" name="action" value="mode_real">
        <div class="field"><input name="site" placeholder="poki.com" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" inputmode="url"><button type="submit">Use real path</button></div>
      </form>
      ${suggestions ? '<p class="sub" style="margin-top:14px">Sites known to need real path:</p><div class="chips">' + suggestions + '</div>' : ''}
    </section>

    <section>
      <h2>Historial de navegación</h2>
      <div class="row"><b>Guardar las páginas visitadas</b><button type="button" class="orbit-switch" role="switch" aria-label="Guardar las páginas visitadas" aria-checked="false" id="historyEnabled">Off</button></div>
      <p>Guarda en este navegador las últimas ${HISTORY_LIMIT} páginas distintas que abras a través de Orbit.</p>
      <details id="historyView"><summary>Ver historial</summary>
        <p id="historyStatus" role="status"></p><div id="historyList"></div>
        <button id="historyClear" type="button" hidden>Borrar todo el historial</button>
      </details>
    </section>

    <section>
      <h2>Modo debug</h2>
      <p>Muestra un contador en las páginas que abras. Tócalo para consultar las peticiones y la navegación de esta pestaña. Se desactiva a las 24 horas.</p>
      <p class="state">Estado: ${o.debugOn ? 'activado' : 'desactivado'}</p>
      <div class="actions">${o.debugOn ? form('debug_off', {}, 'Desactivar') : form('debug_on', {}, 'Activar')}</div>
    </section>

    ${privacySection}
    ${frameSection}
    ${speedSection}
    ${ipSection}
    ${cookieSection}
    ${importSection}
    ${sessionSection}
  </div>

<script>
(function() {
  var root = document.documentElement;
  var bl = document.getElementById('themeLight');
  const enabled = document.getElementById('historyEnabled');
  const visits = document.getElementById('historyList');
  const clearVisits = document.getElementById('historyClear');
  const historyView = document.getElementById('historyView');
  const historyStatus = document.getElementById('historyStatus');
  function historyUnavailable() {
    historyView.open = true;
    historyStatus.textContent = 'No se ha podido acceder al historial en este navegador.';
  }
  function refreshHistory() {
    try {
      const on = localStorage.getItem('${HISTORY_ENABLED}') === '1';
      enabled.setAttribute('aria-checked', String(on));
      enabled.textContent = on ? 'On' : 'Off';
      if (!historyView.open) return;
      const entries = [];
      for (const key of Object.keys(localStorage)) {
        if (!key.startsWith('${VISIT_PREFIX}')) continue;
        try {
          const url = new URL(key.slice('${VISIT_PREFIX}'.length));
          const entry = JSON.parse(localStorage.getItem(key));
          if (['https:', 'http:'].includes(url.protocol) && entry && Number.isFinite(entry.time)) {
            entries.push({ key, url, title:entry.title, time:entry.time });
          }
        } catch { /* Skip incomplete entries. */ }
      }
      visits.replaceChildren();
      for (const entry of entries.sort((a,b) => b.time - a.time)) {
        const row = document.createElement('div');
        row.className = 'row';
        const info = document.createElement('div');
        const link = document.createElement('a');
        link.href = '/' + entry.url.href;
        link.textContent = entry.title || entry.url.hostname;
        const detail = document.createElement('small');
        detail.textContent = entry.url.hostname + ' · ' + new Date(entry.time).toLocaleString('es');
        info.append(link, document.createElement('br'), detail);
        const remove = document.createElement('button');
        remove.textContent = 'Quitar';
        remove.setAttribute('aria-label', 'Quitar del historial: ' + link.textContent);
        remove.onclick = () => {
          try { localStorage.removeItem(entry.key); refreshHistory(); } catch { historyUnavailable(); }
        };
        row.append(info, remove);
        visits.appendChild(row);
      }
      clearVisits.hidden = !entries.length;
      historyStatus.textContent = entries.length ? '' : 'Todavía no hay páginas guardadas.';
    } catch { historyUnavailable(); }
  }
  enabled.onclick = () => {
    try { localStorage.setItem('${HISTORY_ENABLED}', enabled.getAttribute('aria-checked') === 'true' ? '0' : '1'); refreshHistory(); }
    catch { historyUnavailable(); }
  };
  clearVisits.onclick = () => {
    if (!confirm('¿Borrar todo el historial de navegación de Orbit?')) return;
    try {
      for (const key of Object.keys(localStorage)) {
        if (key.startsWith('${VISIT_PREFIX}')) localStorage.removeItem(key);
      }
      refreshHistory();
    } catch { historyUnavailable(); }
  };
  historyView.ontoggle = refreshHistory;
  window.addEventListener('pageshow', refreshHistory);
  window.addEventListener('storage', e => {
    if (!e.key || e.key === '${HISTORY_ENABLED}' || e.key.startsWith('${VISIT_PREFIX}')) refreshHistory();
  });
  refreshHistory();
  var bd = document.getElementById('themeDark');
  function mark() {
    var t = root.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
    bl.setAttribute('aria-pressed', t === 'light' ? 'true' : 'false');
    bd.setAttribute('aria-pressed', t === 'dark' ? 'true' : 'false');
    var m = document.querySelector('meta[name="theme-color"]');
    if (m) m.setAttribute('content', t === 'dark' ? '#0A0A0C' : '#FFFFFF');
  }
  function setTheme(t) {
    root.setAttribute('data-theme', t);
    try { localStorage.setItem('relay-theme', t); } catch (e) {}
    mark();
  }
  bl.addEventListener('click', function() { setTheme('light'); });
  bd.addEventListener('click', function() { setTheme('dark'); });
  mark();

  var ipBtn = document.getElementById('ipBtn');
  if (ipBtn) {
    ipBtn.addEventListener('click', function() {
      var box = document.getElementById('ipbox');
      var you = document.getElementById('ipYou');
      var rel = document.getElementById('ipRelay');
      var via = document.getElementById('ipVia');
      box.hidden = false;
      you.textContent = 'checking…';
      rel.textContent = 'checking…';
      via.textContent = '';
      fetch('/__relay_ip', { cache: 'no-store', credentials: 'same-origin' }).then(function(r) {
        return r.json();
      }).then(function(d) {
        var y = d.you || {};
        var bits = [y.ip || 'unknown'];
        if (y.country) bits.push(y.country);
        if (y.asn) bits.push('AS' + y.asn + (y.org ? ' ' + y.org : ''));
        you.textContent = bits.join(' · ');
        rel.textContent = d.relay ? d.relay.ip : 'unavailable';
        via.textContent = d.colo ? 'via Cloudflare ' + d.colo : '';
      }).catch(function() {
        you.textContent = 'unavailable';
        rel.textContent = 'unavailable';
      });
    });
  }
})();
</script>
</body>
</html>`;
}

// ETag for the Service Worker script: the browser re-checks for an updated SW
// on navigations, and a 304 on those checks saves re-downloading the whole
// script every time. One digest per isolate (memoized), not per request.
let SW_ETAG = null;
async function swScriptEtag() {
  if (!SW_ETAG) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(SW_SCRIPT));
    SW_ETAG = '"' + Array.from(new Uint8Array(digest)).slice(0, 10).map((b) => b.toString(16).padStart(2, '0')).join('') + '"';
  }
  return SW_ETAG;
}

// --- Password gate ---------------------------------------------------------
// Each installation sets its own PASSWORD before serving browsing traffic.
const AUTH_COOKIE = '__relay_pwd';
const AUTH_PATH = '/login';
const LOGOUT_PATH = '/logout';
// Pre-v0.10 URLs; kept as redirects so old bookmarks keep working.
const OLD_AUTH_PATH = '/__relay_login';
const OLD_LOGOUT_PATH = '/__relay_logout';

// `redirect` is user-controlled and gets appended to our origin. Anything
// not a plain absolute path could escape it: "@evil.com" parses as userinfo
// (host becomes evil.com), ".evil.com" as a subdomain of ours. Require a
// single leading slash, else fall back to the homepage.
function safeRedirectPath(r) {
  return typeof r === 'string' && r.charAt(0) === '/' && r.charAt(1) !== '/' && r.charAt(1) !== '\\'
    ? r
    : '/';
}

// The cookie stores a hash of the password, not the password itself, so the
// raw secret isn't sitting in a cookie if it's ever exposed some other way.
// Memoized: with a password set this runs on every request, and the answer
// only changes when the secret does.
let relayPwdHashCache = { pwd: null, hash: null };
async function relayHashPassword(pwd) {
  if (relayPwdHashCache.pwd === pwd) return relayPwdHashCache.hash;
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pwd));
  const hash = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
  relayPwdHashCache = { pwd, hash };
  return hash;
}

function relayGetCookie(request, name) {
  const header = request.headers.get('Cookie');
  if (!header) return null;
  const match = header.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'));
  return match ? decodeURIComponent(match[1]) : null;
}

async function relayIsAuthed(request, env) {
  if (!env || !env.PASSWORD) return false;
  const cookieVal = relayGetCookie(request, AUTH_COOKIE);
  if (!cookieVal) return false;
  return safeEqualStrings(cookieVal, await relayHashPassword(env.PASSWORD));
}

function authPage(redirectTo, wrongPassword, locked) {
  const safeRedirect = escapeHtml(redirectTo || '/');
  const message = locked ? 'Demasiados intentos. Vuelve a probar en unos minutos.'
    : wrongPassword ? 'Contraseña incorrecta. Inténtalo de nuevo.' : '';
  return `<!doctype html>
<html lang="es">
<head>
<link rel="icon" type="image/png" sizes="64x64" href="/__orbit_icon.png?v=curva2"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Acceso · orbit.</title>
${ORBIT_THEME_INIT}
<style>
${ORBIT_ENTRY_CSS}
  body { grid-template-rows:1fr; }
  main { max-width:27rem; }
  label { display:block; margin-bottom:.5rem; font-size:.95rem; font-weight:500; }
  .field { border-radius:.75rem; }
  .field svg { flex:none; margin-left:.75rem; color:var(--muted); }
  .field input { padding-left:.65rem; }
  button { width:100%; margin-top:1rem; border-radius:.75rem; background:var(--text); color:var(--bg); font-size:1rem; font-weight:500; }
  button:hover { background:var(--text); opacity:.85; }
  #hint { color:#a52b23; }
  [data-theme="dark"] #hint { color:#ffada6; }
</style>
</head>
<body>
  <main>
    ${ORBIT_ENTRY_MARK}
    <form method="POST" action="${AUTH_PATH}">
      <input type="hidden" name="redirect" value="${safeRedirect}">
      <label for="access-password">Contraseña de acceso</label>
      <div class="field">
        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>
        <input id="access-password" type="password" name="password" autocomplete="current-password" autocapitalize="none" enterkeyhint="go" required${wrongPassword ? ' aria-invalid="true"' : ''}${message ? ' aria-describedby="hint"' : ''}>
      </div>
      ${message ? `<p id="hint" role="alert">${message}</p>` : ''}
      <button type="submit">Entrar</button>
    </form>
  </main>
</body>
</html>`;
}

// WebSocket close codes: a Worker-side close() only accepts 1000 or 3000-4999
// (a peer reporting 1005/1006/1011... made close() throw, which left the OTHER
// half of the bridge open forever). Map anything else to a valid code, and keep
// the reason short (the protocol caps it at 123 bytes).
function wsSafeClose(sock, code, reason) {
  let c = Number(code);
  if (!(c === 1000 || (c >= 3000 && c <= 4999))) c = (!c || c === 1001 || c === 1005) ? 1000 : 4011;
  try {
    sock.close(c, String(reason || '').slice(0, 40));
  } catch {
    try { sock.close(1000, ''); } catch {}
  }
}

// WebSocket bridging: browser <-> this Worker <-> the real target.
// The client-side WebSocket constructor override (in the injected script)
// routes ws(s) connections through this same path-embedded scheme (e.g.
// /wss://real.com/socket); this is the server-side half that completes the
// handshake on both ends and relays messages/close/error between them.
//
// Cloudflare Workers negotiate an OUTBOUND WebSocket via a plain http(s)
// fetch() with an Upgrade header set — not a literal wss:// URL — and the
// far end is then exposed as `response.webSocket`.
// A handshake that cannot be completed is normally answered with an HTTP error,
// which a page's WebSocket cannot read (it only sees close code 1006). In debug
// mode the socket is instead accepted and closed at once with a code that names
// the failure (4000 + the HTTP status: 4403 = refused, 4502 = unreachable) and a
// short reason, so the page's panel and the game's own handler can see why.
function wsHandshakeFailure(request, status, text) {
  const debug = /(?:^|;\s*)__relay_debug=1/.test(request.headers.get('Cookie') || '');
  if (debug) {
    try {
      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      server.close(4000 + (Number(status) % 1000 || 500), String(text || '').slice(0, 100));
      return new Response(null, { status: 101, webSocket: client });
    } catch {
      // fall through to the plain answer
    }
  }
  return new Response(text, { status: status || 502 });
}

async function handleWebSocketUpgrade(request, url, proxyOrigin) {
  // The page's own origin travels in the query as __relay_po (the injected
  // WebSocket patch adds it; a handshake carries no Referer, so there is no other
  // way to know which page opened the socket). It is removed before forwarding.
  let pageOrigin = null;
  let search = url.search;
  const poMatch = /[?&]__relay_po=([^&]*)/.exec(search);
  if (poMatch) {
    try {
      const candidate = decodeURIComponent(poMatch[1]);
      if (/^https?:\/\/[^\/\s]+$/i.test(candidate)) pageOrigin = new URL(candidate).origin;
    } catch {
      pageOrigin = null;
    }
    search = search.replace(/([?&])__relay_po=[^&]*(&|$)/, (m, a, b) => (b === '&' ? a : ''));
  }
  const targetUrl = url.pathname.slice(1) + search;
  if (!/^wss?:\/\//i.test(targetUrl)) {
    return new Response('Invalid WebSocket target', { status: 400 });
  }

  let parsedTarget;
  try {
    parsedTarget = new URL(targetUrl);
  } catch {
    return new Response('Invalid WebSocket target', { status: 400 });
  }
  if (parsedTarget.origin.replace(/^wss?/, 'https') === proxyOrigin || parsedTarget.host === url.host) {
    return new Response('Refusing to proxy orbit. itself', { status: 400 });
  }
  if (isBlockedTarget(parsedTarget.hostname)) {
    return new Response('Address not allowed', { status: 403 });
  }

  const httpEquivalent = parsedTarget.href.replace(/^ws/, 'http');
  const realOrigin = parsedTarget.origin.replace(/^ws/, 'http');

  const upstreamHeaders = new Headers({
    'Upgrade': 'websocket',
    'Connection': 'Upgrade',
    // The real PAGE's origin (hinted by the client), else the target's own — not
    // our proxy's: many WebSocket servers reject the handshake outright if
    // Origin doesn't match the site that is allowed to open the socket.
    'Origin': pageOrigin || realOrigin,
    // Real browser UA, not a fixed spoofed one — see buildUpstreamHeaders.
    'User-Agent': request.headers.get('User-Agent') || FALLBACK_USER_AGENT
  });
  // Forward subprotocol negotiation. The browser's WebSocket constructor
  // sends its offered protocols in this header; it must eventually see
  // back whichever one the real server actually chose (below), or
  // socket.protocol is empty and strict clients reject the connection.
  const requestedProtocol = request.headers.get('Sec-WebSocket-Protocol');
  if (requestedProtocol) upstreamHeaders.set('Sec-WebSocket-Protocol', requestedProtocol);
  // A real browser handshake also carries these; some servers and WAFs look.
  for (const h of ['Accept-Language', 'Cache-Control', 'Pragma']) {
    const v = request.headers.get(h);
    if (v) upstreamHeaders.set(h, v);
  }

  // The visitor's cookies for the target, so socket handshakes that
  // authenticate by cookie work.
  if (COOKIE_JAR) {
    try {
      const wsTarget = new URL(httpEquivalent);
      const wsCookies = jarCookieHeader(loadJar(request, wsTarget.hostname.toLowerCase()), wsTarget, false, false);
      if (wsCookies) upstreamHeaders.set('Cookie', wsCookies);
    } catch {
      // no cookies for this socket
    }
  }

  let upstream;
  try {
    // 10s is generous for a handshake specifically (not the connection's
    // lifetime — once upstream.webSocket exists below, it's independent of
    // this timeout) while still failing fast on an unreachable game server
    // rather than leaving the connecting UI hanging indefinitely.
    upstream = await fetchUpstream(httpEquivalent, { headers: upstreamHeaders }, 10000, { retry5xx: true });
  } catch (err) {
    return wsHandshakeFailure(request, 502, 'upstream unreachable: ' + err.message);
  }

  const upstreamSocket = upstream.webSocket;
  if (!upstreamSocket) {
    return wsHandshakeFailure(request, upstream.status >= 400 ? upstream.status : 502, 'target refused the socket (HTTP ' + upstream.status + ')');
  }

  let client, server;
  try {
    upstreamSocket.accept();
    [client, server] = Object.values(new WebSocketPair());
    server.accept();
  } catch (err) {
    try { upstreamSocket.close(); } catch {}
    return new Response('WebSocket bridge setup failed: ' + err.message, { status: 502 });
  }

  server.addEventListener('message', (e) => {
    try { upstreamSocket.send(e.data); } catch {}
  });
  upstreamSocket.addEventListener('message', (e) => {
    try { server.send(e.data); } catch {}
  });
  server.addEventListener('close', (e) => wsSafeClose(upstreamSocket, e.code, e.reason));
  upstreamSocket.addEventListener('close', (e) => wsSafeClose(server, e.code, e.reason));
  server.addEventListener('error', () => wsSafeClose(upstreamSocket, 1000, ''));
  upstreamSocket.addEventListener('error', () => wsSafeClose(server, 4011, 'upstream error'));

  // Echo back whichever subprotocol the REAL server actually accepted —
  // not simply the client's request verbatim.
  const acceptedProtocol = upstream.headers.get('Sec-WebSocket-Protocol');
  const responseInit = { status: 101, webSocket: client };
  if (acceptedProtocol) {
    responseInit.headers = { 'Sec-WebSocket-Protocol': acceptedProtocol };
  }
  return new Response(null, responseInit);
}
export default {
  async fetch(request, env, ctx) {
    // Last-resort net under the whole handler: an unexpected error must
    // render the relay's own error page, not Cloudflare's bare "Error 1101".
    try {
      return await handleRelayRequest(request, env, ctx);
    } catch (err) {
      let origin = '';
      try { origin = new URL(request.url).origin; } catch { /* keep empty */ }
      try {
        return errorResponse(origin, 500, 'Something went wrong', 'orbit. hit an unexpected error while handling this request and stopped safely.', String((err && err.message) || err).slice(0, 300), null);
      } catch {
        return new Response('orbit. error', { status: 500, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
      }
    }
  }
};

const CREATOR_INBOX = 'https://orbit.alvarodv33.workers.dev';
function sharingOrigin(env) {
  if (!env?.ORBIT_INBOX_URL) return CREATOR_INBOX;
  try {
    const url = new URL(env.ORBIT_INBOX_URL);
    if (url.protocol === 'https:' && !url.username && !url.password && url.pathname === '/' && !url.search && !url.hash) return url.origin;
  } catch { /* Use the published creator inbox. */ }
  return CREATOR_INBOX;
}

async function readOrbitMessage(request) {
  const reader = request.body?.getReader();
  if (!reader) return new Response(null, { status: 400 });
  let bytes = 0;
  const decoder = new TextDecoder();
  let message = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > 8000) {
      await reader.cancel();
      return new Response(null, { status: 413 });
    }
    message += decoder.decode(value, { stream: true });
  }
  message = (message + decoder.decode()).trim();
  if (!message || message.length > 2000) return new Response(null, { status: 400 });
  return message;
}

function inboxError(status, code) {
  return new Response(null, { status, headers: { 'X-Orbit-Error': code, 'Cache-Control': 'no-store' } });
}

async function receiveSharedMessage(request, env) {
  const publicInbox = new URL(request.url).origin === CREATOR_INBOX;
  if (!publicInbox && !env?.ORBIT_RECEIVE_TOKEN) return new Response(null, { status: 404 });
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } });
  if (!publicInbox && !await safeEqualStrings(request.headers.get('Authorization') || '', 'Bearer ' + env.ORBIT_RECEIVE_TOKEN)) {
    return new Response(null, { status: 403 });
  }
  const kind = request.headers.get('X-Orbit-Share');
  if (!['sugerencia', 'busqueda'].includes(kind)) return new Response(null, { status: 400 });
  const message = await readOrbitMessage(request);
  if (message instanceof Response) return message;
  return saveInboxMessage(env, kind, message);
}

async function saveInboxMessage(env, kind, message) {
  if (!env?.ORBIT_DB?.prepare) return inboxError(503, 'inbox-binding');
  try {
    // Bound the public inbox to 120 accepted rows per minute. The primary key
    // lets SQLite inspect the last 120 entries without scanning the history.
    const insert = () => env.ORBIT_DB.prepare(
      "INSERT INTO buzon_orbit (tipo, texto) SELECT ?, ? WHERE NOT EXISTS (" +
      "SELECT 1 FROM (SELECT fecha_utc FROM buzon_orbit ORDER BY id DESC LIMIT 1 OFFSET 119) " +
      "WHERE fecha_utc > datetime('now', '-1 minute'))"
    ).bind(kind, message).run();
    let result;
    try {
      result = await insert();
    } catch (error) {
      if (!/no such table: (?:main\.)?buzon_orbit\b/i.test(String(error) + ' ' + String(error?.cause))) throw error;
      await env.ORBIT_DB.prepare("CREATE TABLE IF NOT EXISTS buzon_orbit (id INTEGER PRIMARY KEY, fecha_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, tipo TEXT NOT NULL CHECK (tipo IN ('sugerencia','busqueda')), texto TEXT NOT NULL)").run();
      result = await insert();
    }
    if (result.meta.changes === 0) return new Response(null, { status: 429 });
    return new Response(null, { status: 204 });
  } catch (error) {
    console.error('Orbit: D1 buzon_orbit', String(error?.cause || error));
    return inboxError(503, 'inbox-write');
  }
}

async function handleRelayRequest(request, env, ctx) {
    const url = new URL(request.url);
    const proxyOrigin = url.origin;

    if (url.pathname === '/__orbit_inbox') return receiveSharedMessage(request, env);

    const isTouchIcon = url.pathname === '/apple-touch-icon.png';
    if ((isTouchIcon || url.pathname === '/__orbit_icon.png') && (request.method === 'GET' || request.method === 'HEAD')) {
      const body = request.method === 'HEAD' ? null : Uint8Array.from(atob(isTouchIcon ? ORBIT_TOUCH_ICON_PNG : ORBIT_ICON_PNG), c => c.charCodeAt(0));
      return new Response(body, {
        headers: { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=86400' }
      });
    }

    // Liveness probe for uptime monitors: answered before the password gate and
    // reveals nothing.
    if (url.pathname === HEALTH_PATH && (request.method === 'GET' || request.method === 'HEAD')) {
      return new Response(request.method === 'HEAD' ? null : '{"ok":true}', {
        status: 200,
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
      });
    }

    if (!env?.PASSWORD?.trim()) {
      return new Response('Configura el secreto PASSWORD en tu Worker para activar Orbit.', {
        status: 503, headers: { 'Cache-Control': 'no-store' }
      });
    }
    {
      // Pre-v0.10 URLs.
      if (url.pathname === OLD_LOGOUT_PATH) return Response.redirect(proxyOrigin + LOGOUT_PATH, 302);
      if (url.pathname === OLD_AUTH_PATH) return Response.redirect(proxyOrigin + AUTH_PATH + url.search, 302);

      // /login and /logout are short, common names: a proxied site's own
      // root-relative link to its /login that escaped to this origin must
      // still be repaired from the Referer, not answered by the relay.
      const ownRoute = (url.pathname === LOGOUT_PATH || url.pathname === AUTH_PATH) &&
        isRelayOwnRequest(request, url, proxyOrigin);

      if (ownRoute && url.pathname === LOGOUT_PATH) {
        const headers = new Headers({ Location: proxyOrigin + AUTH_PATH });
        headers.append('Set-Cookie', `${AUTH_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
        return new Response(null, { status: 302, headers });
      }

      if (ownRoute && url.pathname === AUTH_PATH) {
        if (request.method === 'POST') {
          if (isCrossSitePost(request, proxyOrigin)) return forbiddenPage();
          let form;
          try {
            form = await request.formData();
          } catch {
            // Malformed body: back to the clean login URL instead of a 1101.
            return Response.redirect(proxyOrigin + AUTH_PATH + '?error=1', 302);
          }
          const submitted = String(form.get('password') || '');
          const redirectTo = safeRedirectPath(String(form.get('redirect') || '/'));
          const loginIp = request.headers.get('CF-Connecting-IP') || 'unknown';
          if (loginLocked(loginIp)) {
            return Response.redirect(proxyOrigin + AUTH_PATH + '?redirect=' + encodeURIComponent(redirectTo) + '&error=2', 302);
          }
          if (await safeEqualStrings(submitted, env.PASSWORD)) {
            loginClear(loginIp);
            const token = await relayHashPassword(env.PASSWORD);
            const headers = new Headers({ Location: proxyOrigin + redirectTo });
            headers.append(
              'Set-Cookie',
              `${AUTH_COOKIE}=${encodeURIComponent(token)}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`
            );
            return new Response(null, { status: 302, headers });
          }
          // Redirect back to the clean login URL rather than rendering the
          // form inline on this POST response — otherwise refreshing after
          // a wrong password re-submits it, and the browser warns about
          // resending form data.
          loginFail(loginIp);
          const back = AUTH_PATH + '?redirect=' + encodeURIComponent(redirectTo) + '&error=1';
          return Response.redirect(proxyOrigin + back, 302);
        }
        // GET (or any other method) — render the login form itself. This is
        // the clean, dedicated URL the address bar shows while signing in,
        // instead of whatever arbitrary destination was originally requested.
        const redirectTo = safeRedirectPath(url.searchParams.get('redirect') || '/');
        const wrongPassword = url.searchParams.get('error') === '1';
        const lockedOut = url.searchParams.get('error') === '2';
        return new Response(authPage(redirectTo, wrongPassword, lockedOut), {
          status: lockedOut ? 429 : (wrongPassword ? 401 : 200),
          headers: Object.assign({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, OWN_PAGE_HEADERS)
        });
      }

      if (!(await relayIsAuthed(request, env))) {
        if (url.pathname === '/__orbit_suggestions') return new Response(null, { status: 401 });
        const dest = url.pathname + url.search;
        return Response.redirect(
          proxyOrigin + AUTH_PATH + '?redirect=' + encodeURIComponent(dest),
          302
        );
      }
    }

    if (url.pathname === '/__orbit_suggestions') {
      if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } });
      if (request.headers.get('Origin') !== proxyOrigin) return new Response(null, { status: 403 });
      const message = await readOrbitMessage(request);
      if (message instanceof Response) return message;
      const kind = request.headers.get('X-Orbit-Share');
      if (kind !== null) {
        if (!['sugerencia', 'busqueda'].includes(kind)) return new Response(null, { status: 400 });
        const inbox = sharingOrigin(env);
        if (!inbox) return new Response(null, { status: 503 });
        if (inbox === CREATOR_INBOX && proxyOrigin === inbox) return saveInboxMessage(env, kind, message);
        try {
          const outgoing = new Request(inbox + '/__orbit_inbox', {
            method: 'POST', redirect: 'error', signal: AbortSignal.timeout(8000),
            headers: env.ORBIT_SEND_TOKEN && inbox !== CREATOR_INBOX
              ? { Authorization: 'Bearer ' + env.ORBIT_SEND_TOKEN, 'X-Orbit-Share': kind }
              : { 'X-Orbit-Share': kind },
            body: message
          });
          const receipt = inbox === proxyOrigin ? await receiveSharedMessage(outgoing, env) : await fetch(outgoing);
          if (receipt.status === 204) return new Response(null, { status: 204 });
          return inboxError(receipt.status >= 400 ? receipt.status : 502, receipt.headers.get('X-Orbit-Error') || 'inbox-response');
        } catch { return inboxError(502, 'inbox-unreachable'); }
      }
      const db = env.ORBIT_DB;
      if (!db) return new Response(null, { status: 503, headers: { 'X-Orbit-Error': 'missing-db' } });
      const insert = () => db.prepare('INSERT INTO sugerencias (texto) VALUES (?)').bind(message).run();
      try {
        try {
          await insert();
        } catch (error) {
          // Workers updated manually may have a bound D1 database without the initial migration.
          if (!/no such table: (?:main\.)?sugerencias\b/i.test(String(error))) throw error;
          await db.prepare('CREATE TABLE IF NOT EXISTS sugerencias (id INTEGER PRIMARY KEY, fecha_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, texto TEXT NOT NULL)').run();
          await insert();
        }
        return new Response(null, { status: 204 });
      } catch {
        console.error('Orbit: error al guardar una sugerencia en ORBIT_DB');
        return new Response(null, { status: 503 });
      }
    }
    if (url.pathname === '/__relay_home' && request.method === 'GET') {
      return new Response(buildHomeHtml(!!(env && env.PASSWORD), env), {
        status: 200,
        headers: Object.assign({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'private, no-store' }, OWN_PAGE_HEADERS)
      });
    }
    if (url.pathname === '/__relay_search' &&
    request.method === 'GET') {

      return await relaySearch(url, env, ctx);
    }

    if (request.headers.get('Upgrade') === 'websocket') {
      if (url.pathname === SPEED_API + 'ws') return speedWsEcho(request, proxyOrigin);
      return handleWebSocketUpgrade(request, url, proxyOrigin);
    }

    if (url.pathname === SW_PATH) {
      const etag = await swScriptEtag();
      if ((request.headers.get('If-None-Match') || '').includes(etag)) {
        return new Response(null, { status: 304, headers: { 'ETag': etag, 'Cache-Control': 'no-cache' } });
      }
      return new Response(SW_SCRIPT, {
        headers: { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-cache', 'ETag': etag }
      });
    }

    // The injected client script (see ScriptInjector). Served from memory, with
    // the content hash in the URL, so the browser keeps it for a year and every
    // later page load costs nothing. Placed before the escape-recovery logic so
    // a proxied page's request for it is never "repaired" into a target fetch.
    if (url.pathname === INJECT_PATH && (request.method === 'GET' || request.method === 'HEAD')) {
      const inj = await getInjected(proxyOrigin, COOKIE_JAR);
      const etag = '"' + inj.ver + '"';
      const injHeaders = {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Cache-Control': 'public, max-age=31536000, immutable',
        'ETag': etag,
        'X-Content-Type-Options': 'nosniff'
      };
      if ((request.headers.get('If-None-Match') || '').includes(etag)) {
        return new Response(null, { status: 304, headers: injHeaders });
      }
      return new Response(request.method === 'HEAD' ? null : inj.text, { status: 200, headers: injHeaders });
    }

    // Debug mode switch: visit /__relay_debug to turn the injected script's
    // verbose diagnostics on for 24 h (cookie), /__relay_debug?on=0 to turn
    // them off. Meant for phones, where editing the worker for a flag is a pain.
    if (url.pathname === DEBUG_PATH) {
      const on = url.searchParams.get('on') !== '0';
      return new Response(
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
        '<link rel="icon" type="image/png" sizes="64x64" href="/__orbit_icon.png?v=curva2"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png"><title>Debug · orbit.</title><style>html{color-scheme:light dark}body{font:16px system-ui;max-width:32rem;margin:3rem auto;padding:0 1.25rem}:root{--surface:Canvas;--text:CanvasText;--text-dim:GrayText;--border:GrayText;--accent:#5270ff}button{padding:9px 14px;cursor:pointer}' + ORBIT_SWITCH_CSS + '</style><body>' +
        '<h2>orbit. debug mode: ' + (on ? 'ON' : 'OFF') + '</h2>' +
        (on ? '<p>Verbose diagnostics are on for 24 hours.</p>' : '') +
        '<form action="' + DEBUG_PATH + '"><input type="hidden" name="on" value="' + (on ? '0' : '1') + '">' +
        '<button class="orbit-switch" role="switch" aria-label="Debug mode" aria-checked="' + on + '">' + (on ? 'On' : 'Off') + '</button></form>' +
        '<p><a href="/">Back to orbit.</a></p>',
        {
          status: 200,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Set-Cookie': '__relay_debug=' + (on ? '1' : '') + '; Path=/; Max-Age=' + (on ? 86400 : 0) + '; Secure; SameSite=Lax',
            'Cache-Control': 'no-store'
          }
        }
      );
    }

    // IP widget data (see IP_WIDGET). Placed before the escape-recovery logic so
    // a proxied page's own /__relay_ip link, if it had one, is not "repaired".
    if (IP_WIDGET && url.pathname === IP_PATH && (request.method === 'GET' || request.method === 'HEAD')) {
      return ipInfoResponse(request);
    }

    // Speed test: the endpoints it measures (before escape recovery, so a proxied
    // page's own /__relay_speed/ path is never "repaired") and its page.
    if (url.pathname.indexOf(SPEED_API) === 0) {
      return handleSpeedApi(request, url, proxyOrigin);
    }
    if (url.pathname === SPEED_PATH && isRelayOwnRequest(request, url, proxyOrigin)) {
      return new Response(speedPage(), {
        status: 200,
        headers: Object.assign({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, OWN_PAGE_HEADERS)
      });
    }

    // Settings page (theme, browsing mode, debug bar, IP, cookie jar, log out).
    // Like /login and /cookies, a proxied site's own /settings link that escaped
    // to this origin is repaired from the Referer instead (see isRelayOwnRequest).
    if (url.pathname === SETTINGS_PATH && isRelayOwnRequest(request, url, proxyOrigin)) {
      const rpHosts = getRealPathHosts(request);
      if (request.method === 'POST') {
        if (isCrossSitePost(request, proxyOrigin)) return forbiddenPage();
        let form;
        try {
          form = await request.formData();
        } catch {
          return Response.redirect(proxyOrigin + SETTINGS_PATH, 302);
        }
        const action = String(form.get('action') || '');
        const headers = new Headers();
        let note = '';
        if (action === 'mode_real' || action === 'mode_original') {
          const site = normalizeSiteInput(form.get('site'));
          const relayHostBare = new URL(proxyOrigin).hostname.replace(/^www\./, '');
          if (!site || site === relayHostBare) {
            note = 'invalid';
          } else {
            const next = rpHosts.filter((h) => h !== site);
            if (action === 'mode_real') {
              if (next.length >= MODE_MAX_SITES) next.shift();
              next.push(site);
              note = 'real';
            } else {
              note = 'original';
            }
            headers.append('Set-Cookie', modeCookieHeader(next));
            // A stale real-path context would otherwise keep re-routing bare paths.
            headers.append('Set-Cookie', CTX_COOKIE + '=; Path=/; Max-Age=0; Secure; SameSite=Lax');
          }
        } else if (/^(rtc|keep|iso|ads)_(on|off)$/.test(action)) {
          const pm = /^(rtc|keep|iso|ads)_(on|off)$/.exec(action);
          const cur = getPrivFlags(request);
          cur[pm[1]] = pm[2] === 'on';
          headers.append('Set-Cookie', privCookieHeader(cur));
          note = pm[1] + '-' + pm[2];
        } else if (action === 'frame_set' || action === 'frame_clear') {
          if (action === 'frame_clear') {
            headers.append('Set-Cookie', frameCookieHeader(null));
            note = 'frame-cleared';
          } else {
            const fo = normalizeFrameOrigin(form.get('origin'), proxyOrigin);
            if (fo) {
              headers.append('Set-Cookie', frameCookieHeader(fo));
              note = 'frame-set';
            } else {
              note = 'frame-invalid';
            }
          }
        } else if (COOKIE_JAR && action === 'cookies_import') {
          const res = importCookies(request, String(form.get('data') || ''), String(form.get('host') || ''));
          for (const h of res.headers) headers.append('Set-Cookie', h);
          note = res.n ? 'imported-' + res.n : 'import-none';
        } else if (action === 'debug_on' || action === 'debug_off') {
          const on = action === 'debug_on';
          headers.append('Set-Cookie', '__relay_debug=' + (on ? '1' : '') + '; Path=/; Max-Age=' + (on ? 86400 : 0) + '; Secure; SameSite=Lax');
          note = on ? 'debug-on' : 'debug-off';
        } else if (COOKIE_JAR && (action === 'cookies_clear_all' || action === 'cookies_clear')) {
          const which = action === 'cookies_clear_all' ? '*' : String(form.get('host') || '');
          const jarNow = loadJar(request);
          for (const [name, meta] of jarNow.raw) {
            if (which === '*' || meta.key === which) headers.append('Set-Cookie', jarExpireHeader(name));
          }
          note = 'cookies';
        }
        headers.set('Location', proxyOrigin + SETTINGS_PATH + (note ? '?note=' + note : ''));
        return new Response(null, { status: 302, headers });
      }
      const settingsHtml = settingsPage({
        proxyHost: new URL(proxyOrigin).host,
        hasPassword: !!(env && env.PASSWORD),
        debugOn: /(?:^|;\s*)__relay_debug=1/.test(request.headers.get('Cookie') || ''),
        realHosts: rpHosts,
        frameOrigin: getFrameOrigin(request, proxyOrigin),
        priv: getPrivFlags(request),
        prefill: normalizeSiteInput(url.searchParams.get('site')),
        note: url.searchParams.get('note') || '',
        jar: COOKIE_JAR ? loadJar(request) : null
      });
      return new Response(settingsHtml, {
        status: 200,
        headers: Object.assign({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, OWN_PAGE_HEADERS)
      });
    }

    // Cookie manager: lists the sites that have cookies in this browser's jar
    // and clears them. Like /login, a proxied site's own /cookies link that
    // escaped to this origin is repaired from the Referer instead.
    if (COOKIE_JAR && url.pathname === COOKIES_PATH && isRelayOwnRequest(request, url, proxyOrigin)) {
      const jarForPage = loadJar(request);
      if (request.method === 'POST') {
        if (isCrossSitePost(request, proxyOrigin)) return forbiddenPage();
        let form;
        try {
          form = await request.formData();
        } catch {
          // Malformed body: nothing to clear, just go back to the manager.
          return Response.redirect(proxyOrigin + COOKIES_PATH, 302);
        }
        const which = String(form.get('host') || '*');
        const headers = new Headers({ Location: proxyOrigin + COOKIES_PATH });
        for (const [name, meta] of jarForPage.raw) {
          if (which === '*' || meta.key === which) headers.append('Set-Cookie', jarExpireHeader(name));
        }
        return new Response(null, { status: 302, headers });
      }
      return new Response(cookiesPage(jarForPage), {
        status: 200,
        headers: Object.assign({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, OWN_PAGE_HEADERS)
      });
    }

    // Some client code (Next.js's router does this) collapses "//" in paths:
    // /https://host/x becomes /https:/host/x. Restore it before anything
    // else treats it as a root-relative reference.
    const collapsed = url.pathname.match(/^\/(https?):\/(?!\/)(.*)$/i);
    if (collapsed) {
      return Response.redirect(proxyOrigin + '/' + collapsed[1] + '://' + collapsed[2] + url.search, recoverStatus(request));
    }

    const alreadyEmbedded = /^\/https?:\/\//i.test(url.pathname);

    // Legacy ?url=... links: never served directly — always redirect to the
    // canonical path-embedded form, so ?url= never lingers in the URL bar.
    if (url.searchParams.has('url') && !alreadyEmbedded) {
      let legacy = url.searchParams.get('url');
      if (!/^https?:\/\//i.test(legacy)) legacy = 'https://' + legacy;
      try {
        const canonical = proxyOrigin + '/' + new URL(legacy).href;
        return Response.redirect(canonical, 301);
      } catch {
        return errorResponse(proxyOrigin, 400, "That address didn't parse", "The URL passed via ?url= couldn't be read as a valid address.", null, legacy);
      }
    }

    // Any other request that isn't already correctly path-embedded is a
    // root-relative reference that escaped to the bare origin (a direct
    // `location.href = '/x'` assignment, a request the Service Worker hasn't
    // taken control of yet, etc). Recover the real target from the request's
    // Referer — the browser sets this automatically to whichever proxied
    // page issued the request — and redirect to the corrected URL rather
    // than silently failing or mis-serving it.
    if (!alreadyEmbedded) {
      // Real-path-mode context (see MODE_COOKIE): the address bar holds a
      // bare real path, so Referer can't say which site it belongs to. The
      // injected script left the real origin in a cookie.
      let ctxOrigin = null;
      try {
        const rawCtx = relayGetCookie(request, CTX_COOKIE);
        if (rawCtx && /^https?:\/\/[^/\s]+$/i.test(rawCtx)) ctxOrigin = rawCtx;
      } catch {
        // ignore malformed cookie
      }
      const canUseCtx = !!ctxOrigin && (url.pathname !== '/' || !!url.search) && !looksLikeBareDomain(url.pathname);
      // A reload / typed address is browser-initiated: its Referer is stale
      // (whatever page originally linked here), so trust the cookie first.
      const browserInitiated =
        request.headers.get('Sec-Fetch-Site') === 'none' && request.headers.get('Sec-Fetch-Mode') === 'navigate';
      if (canUseCtx && browserInitiated) {
        return Response.redirect(proxyOrigin + '/' + ctxOrigin + url.pathname + url.search, recoverStatus(request));
      }

      const ref = request.headers.get('Referer');
      if (ref) {
        try {
          const refUrl = new URL(ref);
          if (refUrl.origin === proxyOrigin) {
            const embedded = refUrl.pathname.slice(1);
            const m = embedded.match(/^(https?:\/\/[^/]+)/);
            if (m) {
              const corrected = proxyOrigin + '/' + m[1] + url.pathname + url.search;
              return Response.redirect(corrected, recoverStatus(request));
            }
          }
        } catch {
          // fall through
        }
      }
      // Referer couldn't place it (e.g. the page is in real-path mode, so its
      // Referer is itself a bare path): fall back to the cookie.
      if (canUseCtx) {
        return Response.redirect(proxyOrigin + '/' + ctxOrigin + url.pathname + url.search, recoverStatus(request));
      }
    }

    // Placed after the Referer-recovery block above on purpose: a favicon
    // request issued from a proxied page carries a Referer and gets
    // redirected to the TARGET's own favicon — keep that. These only need
    // handling when recovery can't fire (homepage visits, stripped
    // referrers, crawlers), where they'd otherwise fall through to the
    // bare-hostname path and trigger a doomed upstream fetch of
    // https://favicon.ico plus a rendered 502 on every homepage visit.
    if (url.pathname === '/favicon.ico') {
      return new Response(null, {
        status: 204,
        headers: { 'Cache-Control': 'public, max-age=86400' }
      });
    }
    if (url.pathname === '/robots.txt') {
      return new Response('User-agent: *\nDisallow: /\n', {
        headers: { 'Content-Type': 'text/plain; charset=utf-8' }
      });
    }

    // Path-embedded target, e.g. "/https://example.com/page" + "?x=1"
    let targetUrl = url.pathname.slice(1) + url.search;

    if (!targetUrl) {
      return new Response(buildHomeHtml(!!(env && env.PASSWORD), env), {
        status: 200,
        headers: Object.assign({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'private, no-store' }, OWN_PAGE_HEADERS)
      });
    }

    // No scheme and no Referer to recover from — treat as a bare domain
    // typed directly (e.g. someone navigated straight to
    // proxy.dev/example.com with no prior proxied page).
    if (!/^https?:\/\//i.test(targetUrl)) {
      targetUrl = 'https://' + targetUrl;
    }

    // Defensive cap against pathological input, before even trying to parse it.
    if (targetUrl.length > 8000) {
      return errorResponse(proxyOrigin, 414, 'That address is too long', "The target URL exceeds what orbit. will attempt to proxy.", null, targetUrl.slice(0, 200) + '…');
    }

    let parsedTarget;
    try {
      parsedTarget = new URL(targetUrl);
    } catch {
      return errorResponse(proxyOrigin, 400, "That address didn't parse", "The target couldn't be read as a valid URL — check it for typos.", null, targetUrl);
    }
    if (!['http:', 'https:'].includes(parsedTarget.protocol)) {
      return errorResponse(proxyOrigin, 400, 'Unsupported protocol', 'orbit. only forwards http:// and https:// addresses.', null, parsedTarget.href);
    }
    // Refuse a self-referential target — otherwise the Worker would fetch
    // its own origin, recursively, on a crafted or accidental link. Compared by
    // host as well as origin, so http://<relay> cannot slip past the check.
    if (parsedTarget.origin === proxyOrigin || parsedTarget.host === url.host) {
      return errorResponse(proxyOrigin, 400, 'Refusing to proxy itself', "This address points back at the proxy's own origin, which would cause it to fetch itself.", null, parsedTarget.href);
    }

    // Who is asking: the real site of the page that made this request.
    const pageCtx = resolvePageContext(request, proxyOrigin);

    // Names a page derived from the relay's hostname (see DERIVED_HOST_ALIASES).
    let aliased = false;
    if (DERIVED_HOST_ALIASES && pageCtx.origin) {
      try {
        const mapped = mapDerivedHost(
          parsedTarget.hostname.toLowerCase(),
          new URL(proxyOrigin).hostname.toLowerCase(),
          new URL(pageCtx.origin).hostname.toLowerCase()
        );
        if (mapped) {
          const translated = new URL(parsedTarget.href);
          translated.hostname = mapped;
          parsedTarget = translated;
          aliased = true;
        }
      } catch {
        // leave the target as it was
      }
    }

    // Cloudflare analytics/speculation endpoints on the TARGET's domain (RUM
    // beacons, Speculation Rules) have no meaning through the relay and only
    // produce 404/405 noise. Acknowledge and drop them.
    if (parsedTarget.pathname === '/cdn-cgi/rum' || parsedTarget.pathname === '/cdn-cgi/speculation') {
      return new Response(null, { status: 204 });
    }

    // Private, loopback, link-local and reserved addresses and local-only names
    // (see isBlockedTarget). Checked after derived-host translation, so the name
    // that would really be fetched is the one judged.
    if (isBlockedTarget(parsedTarget.hostname)) {
      return errorResponse(proxyOrigin, 403, 'Address not allowed', 'orbit. does not connect to private, local or reserved addresses.', null, parsedTarget.href);
    }

    if (BLOCKED_HOSTS.test(parsedTarget.hostname)) return new Response(null, { status: 204 });

    // Game context (see GAME_MODE): the target itself, or the page that made
    // the request, is a game portal / game host.
    let gameCtx = false;
    if (GAME_MODE) {
      gameCtx = GAME_HOSTS.test(parsedTarget.hostname);
      if (!gameCtx && pageCtx.origin) {
        try {
          gameCtx = GAME_HOSTS.test(new URL(pageCtx.origin).hostname);
        } catch {
          // unknown page: not a game context
        }
      }
    }
    // Ad / analytics requests from a game: refuse like an ad-blocker would, so
    // the SDK's own "no ads" path runs instead of the game waiting on them.
    const privFlags = getPrivFlags(request);
    const blockAds = !privFlags.ads && (!gameCtx || GAME_BLOCK_ADS);
    if (blockAds) refreshShieldHosts(ctx);
    const bannerFrame = /(^|\.)phncdn\.com$/i.test(parsedTarget.hostname) && /^\/iframe-[\d.]+\.html$/i.test(parsedTarget.pathname);
    const reportedPreroll = REPORTED_PREROLL.test(parsedTarget.pathname) &&
      (PORNHUB_HOST.test(parsedTarget.hostname) || (pageCtx.origin && PORNHUB_HOST.test(new URL(pageCtx.origin).hostname)));
    if (blockAds && (shieldHosts.has(parsedTarget.hostname) || reportedPreroll || TRAFFICJUNKY_HOST.test(parsedTarget.hostname) || bannerFrame || WEB_AD_HOSTS.test(parsedTarget.hostname) || (gameCtx && GAME_AD_HOSTS.test(parsedTarget.hostname)) || VIDEO_AD_PATH.test(parsedTarget.pathname))) {
      // 204 for a request that sends something (an auction, a beacon), 403 for a
      // fetch (a script, a pixel, a frame): see GAME_BLOCK_ADS.
      const sends = request.method !== 'GET' && request.method !== 'HEAD';
      return new Response(null, { status: sends ? 204 : 403, headers: { 'Cache-Control': 'no-store', 'X-Relay-Blocked': '1', 'Server-Timing': 'orbit_shield' } });
    }
    const gameAsset = gameCtx && GAME_ASSET_PATH.test(parsedTarget.pathname);

    // Game frames load from the second hostname when one is set (see
    // normalizeFrameOrigin). Only a frame navigation to a game-frame host is
    // moved; the cookie that names the hostname exists only on the relay's main
    // origin, so a request already on the second hostname is never redirected
    // again. unsafe-url keeps the full portal URL as the Referer across the
    // cross-origin hop, which the game reads as document.referrer.
    if (GAME_MODE && request.method === 'GET' &&
        /^(iframe|frame)$/.test(request.headers.get('Sec-Fetch-Dest') || '') &&
        GAME_FRAME_HOSTS.test(parsedTarget.hostname)) {
      const frameOrigin = getFrameOrigin(request, proxyOrigin);
      if (frameOrigin) {
        return new Response(null, {
          status: 302,
          headers: { 'Location': frameOrigin + '/' + parsedTarget.href, 'Referrer-Policy': 'unsafe-url', 'Cache-Control': 'no-store' }
        });
      }
    }

    // Edge cache: identical proxied requests skip origin + rewriting entirely.
    // GET-only — the Cache API throws on non-GET requests.
    // Cookie jar (see COOKIE_JAR): this visitor's cookies for the target, as an
    // ordinary Cookie header. A request carrying cookies is personalized, so
    // it bypasses every cache below.
    const jarOn = COOKIE_JAR;
    const jar = jarOn ? loadJar(request, parsedTarget.hostname.toLowerCase()) : null;
    let jarCtx = null;
    let cookieHeader = '';
    if (jarOn) {
      let pageSite = '';
      try {
        const po = pageCtx.origin;
        if (po) pageSite = siteOf(new URL(po).hostname);
      } catch {
        // unknown page: treated as same-site
      }
      jarCtx = {
        pageSite,
        topNav: request.method === 'GET' &&
          request.headers.get('Sec-Fetch-Mode') === 'navigate' &&
          request.headers.get('Sec-Fetch-Dest') === 'document'
      };
      const crossSite = !!pageSite && siteOf(parsedTarget.hostname) !== pageSite;
      cookieHeader = jarCookieHeader(jar, parsedTarget, crossSite, jarCtx.topNav);
    }

    // Range requests and HLS/DASH manifests must not go through the blanket
    // edge cache: a cached live playlist is stale within seconds (live video
    // stalls), and a cached FULL body must never answer a Range request (the
    // cache key ignores Range, so seeking and resumed downloads broke).
    const noEdgeCache = request.headers.has('Range') || /\.(m3u8|mpd)$/i.test(parsedTarget.pathname);

    const cacheable = request.method === 'GET' && !cookieHeader && !noEdgeCache;
    const cache = caches.default;
    // The cache key embeds a token derived from the request's Accept header:
    // the real browser's Accept is forwarded upstream, so the same URL can
    // legitimately have different bytes per browser (AVIF vs WebP vs PNG).
    // Keying on URL alone served the first visitor's format to everyone for
    // the full TTL. The token exists only in the cache key — the upstream
    // fetch still uses the untouched target URL.
    const acceptToken = request.headers.get('Accept') || 'no-accept';
    // Built only when it can be used, and from the URL alone: the old
    // `new Request(url, request)` copied every header of every request.
    const cacheKey = cacheable
      ? new Request((aliased ? proxyOrigin + '/' + parsedTarget.href : request.url) + (url.search ? '&' : '?') + '__relay_acc=' + encodeURIComponent(acceptToken) + '&__relay_blockads=' + Number(blockAds))
      : null;
    // With the jar on, HTML is never stored, so a document or an API call can
    // never hit the cache - skip the lookup (a network round trip) for them.
    // Game assets are the exception: they are fetched with fetch()/XHR
    // (destination "empty") yet are static, and worth a lookup.
    const fetchDest = request.headers.get('Sec-Fetch-Dest') || '';
    const cacheLookup = cacheable &&
      (gameAsset || !(jarOn && /^(document|iframe|frame|empty|embed|object|worker|sharedworker|serviceworker|manifest|report|xslt|fencedframe)$/.test(fetchDest)));
    if (cacheLookup) {
      let cached = null;
      try {
        cached = await cache.match(cacheKey);
      } catch {
        cached = null;   // a throwing cache is a miss, never a failed request
      }
      if (cached) return cached;
    }

    const upstreamInit = {
      method: request.method,
      headers: buildUpstreamHeaders(request, proxyOrigin, parsedTarget.origin, pageCtx),
      redirect: 'follow',
      // cacheEverything is only safe for anonymous responses, so it is off
      // for any request that carries jar cookies and — once the cookie jar is
      // on, since a first visit can set a cookie that a cached copy would
      // never replay to the next visitor — for everything except static
      // assets (script/style/image/font, and game assets fetched via
      // fetch()/XHR). With the jar off it applies as before. It caches at
      // Cloudflare's fetch layer (not just our own edge cache below), which
      // cuts a real origin round-trip on repeat hits.
      // cacheTtlByStatus, not cacheTtl: with cacheEverything, cacheTtl
      // applies to error statuses too, so a single transient 500/404 was
      // replayed from Cloudflare's cache to every visitor for the full
      // TTL. 1s on the error ranges is effectively "don't cache" without
      // relying on 0-TTL handling.
      cf: (noEdgeCache || cookieHeader || (jarOn && !gameAsset && !/^(script|style|image|font)$/.test(fetchDest)))
        ? undefined
        : { cacheEverything: true, cacheTtlByStatus: { '200-299': gameAsset ? 86400 : (gameCtx ? 3600 : 300), '400-499': 1, '500-599': 1 } }
    };
    if (cookieHeader) upstreamInit.headers.set('Cookie', cookieHeader);

    // Forward the real request body for non-GET/HEAD methods — previously
    // every upstream fetch was an implicit GET regardless of the incoming
    // request, silently dropping POST bodies (breaks GraphQL calls, search
    // suggestions, and anything else proxied fetch/XHR calls send as POST).
    if (!['GET', 'HEAD'].includes(request.method) && request.body) {
      const authBody = await maybeRewriteAuthBody(request, parsedTarget, proxyOrigin, pageCtx);
      if (authBody !== null) {
        upstreamInit.body = authBody;
      } else {
        upstreamInit.body = request.body;
        upstreamInit.duplex = 'half';
      }
    }

    const upstreamHref = stripProxyFromQuery(parsedTarget, proxyOrigin, pageCtx.origin);
    // Long-polling (socket.io's polling transport, Engine.IO, SSE-like endpoints)
    // holds a response for 25-30 s before sending headers, which the 20 s header
    // timeout read as a dead target and turned into a 502: "connection error".
    // Game traffic and anything that looks like long-polling gets 90 s.
    const upstreamTimeout = (gameCtx || /\/socket\.io\/|\/engine\.io\/|[?&]transport=polling|[?&]EIO=/i.test(parsedTarget.pathname + parsedTarget.search))
      ? 90000 : undefined;

    let upstream;
    try {
      if (jarOn) {
        // One hop only. A redirect is handed back to the browser (below), which
        // follows it by itself - exactly as it would against the real site:
        // method and body semantics, the address bar and one-shot content all
        // behave naturally - and each hop passes through the Worker again, so
        // cookies set on a redirect are stored before the next hop is made.
        upstream = await fetchUpstream(upstreamHref, Object.assign({}, upstreamInit, { redirect: 'manual' }), upstreamTimeout, { retry5xx: gameCtx && GAME_RETRY && !GAME_AD_HOSTS.test(parsedTarget.hostname) });
        storeSetCookies(jar, new URL(upstreamHref), getSetCookies(upstream.headers), privFlags.keep ? 30 * 24 * 3600 * 1000 : 0);
      } else {
        upstream = await fetchUpstream(upstreamHref, upstreamInit, upstreamTimeout, { retry5xx: gameCtx && GAME_RETRY && !GAME_AD_HOSTS.test(parsedTarget.hostname) });
      }
    } catch (error) {
      return errorResponse(proxyOrigin, 502, "Couldn't reach that address", 'The request to the target failed before any response came back.', (derivedHostHint(parsedTarget.hostname, proxyOrigin) + ' ' + error.message).trim(), parsedTarget.href);
    }

    // Clear-Site-Data: a logout that asks the browser to clear the site's cookies.
    // The header itself is stripped below (it must never act on the relay's own
    // storage), so the cookie part is honoured against the JAR instead.
    if (jarOn && /"(cookies|\*)"/i.test(upstream.headers.get('Clear-Site-Data') || '')) {
      const csdHost = parsedTarget.hostname.toLowerCase();
      for (const [name, meta] of Array.from(jar.raw)) {
        if (csdHost === meta.key || csdHost.endsWith('.' + meta.key)) {
          jar.ops.push(jarExpireHeader(name));
          jar.raw.delete(name);
        }
      }
    }

    // The FINAL url after any redirects fetch() followed. Captured BEFORE any
    // header re-wrap below: a re-wrapped Response (new Response(body, init))
    // has an empty .url, which silently lost the final-URL handling for every
    // site that sends one of the headers we strip.
    const upstreamFinalUrl = upstream.url || '';

    // Cloudflare's own edge — not the target site — returns these statuses
    // for connectivity failures (DNS didn't resolve, origin unreachable,
    // etc). fetch() doesn't throw for these; it resolves as a normal-looking
    // HTML response, which would otherwise get rewritten and served as if
    // it were the real page. Show our own explanation instead.
    const CF_EDGE_ERROR_STATUSES = new Set([520, 521, 522, 523, 524, 525, 526, 527, 530]);
    if (CF_EDGE_ERROR_STATUSES.has(upstream.status)) {
      return errorResponse(proxyOrigin, 502, "Couldn't reach that address", "The target domain didn't respond — it may not exist, or is temporarily unreachable.", derivedHostHint(parsedTarget.hostname, proxyOrigin) || 'Double-check the address for typos.', parsedTarget.href);
    }

    // Headers that would act on the RELAY'S origin (HSTS, Clear-Site-Data, CSP,
    // X-Frame-Options, Link preloads, ...) or strip the Referer from this
    // file's own subrequests (Referrer-Policy) are dropped from every
    // passthrough. The HTML path rebuilds its headers from scratch anyway; this
    // covers every path below. Re-wraps only when one is present, so the
    // zero-copy passthrough is untouched otherwise.
    upstream = stripResponseHeaders(upstream, UNSAFE_RESPONSE_HEADERS);
    // WebAssembly.instantiateStreaming needs application/wasm exactly.
    upstream = fixWasmType(upstream, parsedTarget.pathname);

    // Cookie changes from this response, ready to hand to the browser.
    const jarSetCookies = jarOn ? jarSetCookieHeaders(jar) : [];

    // A redirect: rewrite Location to stay inside the relay and let the browser
    // follow it, with this hop's cookies attached.
    if (jarOn && [301, 302, 303, 307, 308].includes(upstream.status)) {
      const loc = upstream.headers.get('Location');
      let dest = '';
      if (loc) {
        try {
          const u = new URL(loc, upstreamHref);
          if (/^https?:$/.test(u.protocol)) dest = proxyOrigin + '/' + u.href;
        } catch {
          dest = '';
        }
      }
      if (dest) {
        const rh = new Headers({ Location: dest });
        const cc = upstream.headers.get('Cache-Control');
        if (cc) rh.set('Cache-Control', cc);
        withJarCookies(rh, jarSetCookies);
        return new Response(null, { status: upstream.status, headers: rh });
      }
      if (loc && !dest) {
        // A Location the relay can't safely wrap — a custom scheme (store
        // links, protocol handlers) or an unparseable value. Handing the raw
        // header through would navigate the browser OUT of the relay; drop
        // the header and serve the body, which the browser then renders.
        const rh = new Headers();
        const ct = upstream.headers.get('Content-Type');
        if (ct) rh.set('Content-Type', ct);
        withJarCookies(rh, jarSetCookies);
        return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: rh });
      }
    }

    const contentType = upstream.headers.get('content-type') || '';
    // Statuses that must not carry a body. A 304 can still advertise
    // text/html; feeding it to HTMLRewriter and wrapping the result in a new
    // Response throws a TypeError (null-body status with a body), which used
    // to surface as the relay's 500 page instead of the real 304.
    const nullBodyStatus = upstream.status === 101 || upstream.status === 204 || upstream.status === 205 || upstream.status === 304;
    // XHTML is rewritable too — previously application/xhtml+xml streamed
    // through untouched (raw links, no injected script). Served as
    // text/html below, which real-world XHTML renders under fine; the one
    // known hazard is XHTML's legal self-closing external <script/>,
    // which HTML parsing treats as an unclosed <script> tag.
    // A response the server marks as a download (Content-Disposition: attachment)
    // is a file, even when its type is text/html: it must reach the browser byte
    // for byte, not with the relay's scripts injected into it.
    const isAttachment = /^\s*attachment/i.test(upstream.headers.get('content-disposition') || '');
    const isHtml = !nullBodyStatus && !isAttachment &&
      (contentType.includes('text/html') || contentType.includes('application/xhtml+xml'));

    // Non-HTML: stream through untouched, but for static asset types (JS,
    // CSS, fonts, images, wasm, game bundles) that browsers otherwise
    // under-cache, extend Cache-Control client-side AND store at the edge — a
    // chunk fetched by one visitor is then served instantly to the next,
    // skipping the origin and the Worker's rewriting path entirely.
    if (!isHtml) {
      // Search engines increasingly deliver actual result data via a
      // separate payload fetched by client-side JS (confirmed for
      // DuckDuckGo's links.duckduckgo.com/d.js) rather than embedding
      // results in the initial HTML at all — HTMLRewriter can never reach
      // this, since it only ever sees that initial response. Rewriting the
      // URLs in the response TEXT itself, here, means the data is already
      // correct by the time the page's own JS parses and uses it — no
      // fighting a framework's own re-rendering after the fact. Narrow and
      // explicit: a small, known list of search-engine data hosts, not a
      // general "rewrite URLs in any response" rule, which would risk
      // corrupting arbitrary application code that uses URL-like strings
      // for its own internal logic.
      // HLS / DASH manifests (see rewriteHlsPlaylist). Live playlists are never
      // cached (noEdgeCache above); a body too large to be a manifest is handed
      // back untouched.
      if (request.method === 'GET' && upstream.status === 200 && !nullBodyStatus &&
          (isHlsPlaylist(contentType, parsedTarget.pathname) || isDashManifest(contentType, parsedTarget.pathname)) &&
          parseInt(upstream.headers.get('content-length') || '0', 10) < MANIFEST_MAX_BYTES) {
        const manifestText = await upstream.text();
        let manifestOut = manifestText;
        if (manifestText.length < MANIFEST_MAX_BYTES) {
          const manifestBase = upstreamFinalUrl || parsedTarget.href;
          manifestOut = isHlsPlaylist(contentType, parsedTarget.pathname)
            ? rewriteHlsPlaylist(manifestText, manifestBase, proxyOrigin, blockAds)
            : rewriteDashManifest(manifestText, manifestBase, proxyOrigin);
        }
        const manifestHeaders = new Headers(upstream.headers);
        withJarCookies(manifestHeaders, jarSetCookies);
        // .text() already decoded the body: stale length / encoding claims would
        // truncate or fail it in the browser.
        manifestHeaders.delete('Content-Encoding');
        manifestHeaders.delete('Content-Length');
        manifestHeaders.delete('Transfer-Encoding');
        return new Response(manifestOut, { status: 200, headers: manifestHeaders });
      }

      if (SEARCH_DATA_HOSTS.has(parsedTarget.hostname) && !nullBodyStatus) {
        const text = await upstream.text();
        const rewritten = rewriteEmbeddedUrls(text, upstreamFinalUrl || parsedTarget.href, proxyOrigin);
        const dataHeaders = new Headers(upstream.headers);
        withJarCookies(dataHeaders, jarSetCookies);
        // .text() already returned the DECODED body — stale length and
        // encoding claims would truncate or fail the response in the
        // browser. Egress compression is applied again automatically.
        dataHeaders.delete('Content-Encoding');
        dataHeaders.delete('Content-Length');
        dataHeaders.delete('Transfer-Encoding');
        return new Response(rewritten, {
          status: upstream.status,
          statusText: upstream.statusText,
          headers: dataHeaders
        });
      }

      if (upstream.status === 200 && (isLongCacheable(contentType) || gameAsset)) {
        const headers = new Headers(upstream.headers);
        // Extend client-side caching ONLY when upstream didn't express its
        // own freshness policy: an explicit no-store / no-cache / private /
        // max-age is the site author telling the browser how stale this file
        // may get — overriding it could pin a redeployed, un-hashed script
        // for a day. Silence (common for CDN-hosted hashed assets) is where
        // the 24 h extension actually helps.
        const upstreamCC = (headers.get('Cache-Control') || '').toLowerCase();
        const maxAgeMatch = upstreamCC.match(/max-age\s*=\s*(\d+)/);
        const hardForbids = /(?:^|,)\s*(?:no-store|private)\b/.test(upstreamCC);
        let upstreamForbids = hardForbids || /(?:^|,)\s*no-cache\b/.test(upstreamCC) ||
          (maxAgeMatch ? parseInt(maxAgeMatch[1], 10) === 0 : false);
        if (gameAsset && upstreamForbids && !hardForbids) {
          // Versioned game bundles are often sent no-cache / max-age=0, which
          // makes every replay re-download them (and burns Worker requests).
          // Keep them for an hour; no-store and private are still honoured.
          headers.set('Cache-Control', 'public, max-age=3600');
          upstreamForbids = false;
        } else if (!upstreamForbids && !maxAgeMatch) {
          // stale-while-revalidate: a visit after the day still paints from cache while
          // the browser refreshes the file in the background.
          headers.set('Cache-Control', 'public, max-age=86400, stale-while-revalidate=604800');
        }
        withJarCookies(headers, jarSetCookies);
        const asset = new Response(upstream.body, {
          status: upstream.status,
          statusText: upstream.statusText,
          headers
        });
        // .clone() tees the stream, roughly doubling in-flight buffering —
        // fine for a typical script/image, wasteful and riskier for a large
        // game/WASM bundle (these commonly run 50-200MB+). Skip our OWN
        // edge-cache write above the threshold; the browser still benefits
        // from the Cache-Control header above either way.
        const lengthHeader = upstream.headers.get('content-length');
        const tooLargeToCache = lengthHeader && parseInt(lengthHeader, 10) > ASSET_CACHE_SIZE_LIMIT;
        if (cacheable && !tooLargeToCache && !jarSetCookies.length && !upstreamForbids) {
          // .catch: a rejected put (Vary: *, oversized entry) must surface
          // only as a log line, never take the request down with it.
          ctx.waitUntil(cache.put(cacheKey, asset.clone()).catch(() => {}));
        }
        return asset;
      }
      return jarSetCookies.length ? rebuildWithJarCookies(upstream, jarSetCookies) : stripSetCookie(upstream);
    }

    // If the target redirected (bbc.com -> www.bbc.com), send the browser to
    // the FINAL url so location.pathname matches the <base> we inject below.
    // Otherwise page JS that reads location.pathname and feeds it back into
    // history/URL APIs produces mismatched paths. Top-level/iframe
    // navigations only; subresource fetches follow redirects natively.
    if (request.method === 'GET' && request.headers.get('Sec-Fetch-Mode') === 'navigate' && upstreamFinalUrl) {
      try {
        const finalUrl = new URL(upstreamFinalUrl);
        const requestedUrl = new URL(upstreamHref);
        finalUrl.hash = '';
        requestedUrl.hash = '';
        if (finalUrl.href !== requestedUrl.href && finalUrl.origin !== proxyOrigin) {
          const rh = new Headers({ Location: proxyOrigin + '/' + finalUrl.href });
          withJarCookies(rh, jarSetCookies);
          return new Response(null, { status: 302, headers: rh });
        }
      } catch {
        // fall through and serve normally
      }
    }

    // The final URL after any redirects fetch() followed server-side — using
    // the pre-redirect parsedTarget.href here would resolve every relative
    // link/script/etc against the wrong page whenever the target redirects
    // (auth flows, trailing-slash/canonical redirects, moved domains).
    const baseUrl = upstreamFinalUrl || parsedTarget.href;
    const proxiedBase = proxyOrigin + '/' + baseUrl;

    // Real-path mode: hand the injected script the real path to show.
    let spoofPath = '';
    try {
      const finalForPath = new URL(baseUrl);
      if (isRealPathHost(finalForPath.hostname, getRealPathHosts(request))) spoofPath = finalForPath.pathname + finalForPath.search;
    } catch {
      // leave empty
    }

    // The injected client script lives at INJECT_PATH (cached for a year); the
    // page only gets a tiny config script plus a <script src> carrying the hash.
    const injected = await getInjected(proxyOrigin, COOKIE_JAR);
    // A document served by a host that hosts the game itself runs the client
    // script in lean mode (see GAME_FRAME_HOSTS).
    let leanFrame = false;
    if (GAME_MODE) {
      try {
        leanFrame = GAME_FRAME_HOSTS.test(new URL(baseUrl).hostname);
      } catch {
        leanFrame = false;
      }
    }

    const rewriter = new HTMLRewriter()
      .on('meta[name]', new MetaReferrerRewriter())
      .on('meta[http-equiv]', new MetaReferrerRewriter())
      .on('a[href]', new AttrRewriter('href', baseUrl, proxyOrigin))
      .on('img[src]', new AttrRewriter('src', baseUrl, proxyOrigin))
      .on('img', new ImgDecodingRewriter())
      .on('script[src]', new AttrRewriter('src', baseUrl, proxyOrigin))
      .on('link[href]', new AttrRewriter('href', baseUrl, proxyOrigin))
      .on('iframe[src]', new AttrRewriter('src', baseUrl, proxyOrigin))
      .on('video[src]', new AttrRewriter('src', baseUrl, proxyOrigin))
      .on('video[poster]', new AttrRewriter('poster', baseUrl, proxyOrigin))
      .on('audio[src]', new AttrRewriter('src', baseUrl, proxyOrigin))
      .on('source[src]', new AttrRewriter('src', baseUrl, proxyOrigin))
      .on('embed[src]', new AttrRewriter('src', baseUrl, proxyOrigin))
      .on('object[data]', new AttrRewriter('data', baseUrl, proxyOrigin))
      .on('form', new FormRewriter(baseUrl, proxyOrigin))
      .on('button[formaction]', new AttrRewriter('formaction', baseUrl, proxyOrigin))
      .on('input[formaction]', new AttrRewriter('formaction', baseUrl, proxyOrigin))
      .on('img[srcset]', new SrcsetRewriter(baseUrl, proxyOrigin))
      .on('source[srcset]', new SrcsetRewriter(baseUrl, proxyOrigin))
      .on('meta[http-equiv]', new MetaRefreshRewriter(baseUrl, proxyOrigin))
      .on('meta[http-equiv]', new MetaCspRemover())
      .on('head', new BaseTagInjector(proxiedBase))
      .on('head', new ScriptInjector(proxyOrigin, spoofPath, gameCtx, injected.ver, leanFrame, privFlags));

    if (blockAds) {
      for (const selector of ['ins.adsbygoogle', 'div[id^="div-gpt-ad-"]', 'iframe[id^="google_ads_iframe_"]']) {
        rewriter.on(selector, { element(el) { el.remove(); } });
      }
    }
    if (blockAds && PORNHUB_HOST.test(new URL(baseUrl).hostname)) {
      rewriter.on('head', { element(el) {
        el.append('<style>iframe[src*="phncdn.com/iframe-"],iframe[src*="trafficjunky."],.ad-link[href*="#advertising"]{display:none!important}</style>', { html: true });
      } });
      if (new URL(baseUrl).pathname === '/view_video.php') {
        rewriter.on('script:not([src])', new PornhubPlayerOptions());
      }
    }
    const transformed = rewriter.transform(upstream);

    // HTMLRewriter passes the bytes it does not touch through unchanged, so the
    // document stays in its own encoding. Labelling every page utf-8 turned
    // Shift_JIS, GBK, windows-1251... pages into mojibake. Keep the charset the
    // server declared; without one, say nothing and let the browser read the
    // page's own <meta charset>.
    const charsetMatch = /charset\s*=\s*"?([^;"\s]+)/i.exec(contentType);
    const htmlHeaders = new Headers({
      'Content-Type': charsetMatch ? 'text/html; charset=' + charsetMatch[1] : 'text/html',
      // A page built with the visitor's cookies must not be stored by shared caches.
      'Cache-Control': 'private, no-cache'
    });
    withJarCookies(htmlHeaders, jarSetCookies);
    const response = new Response(transformed.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: htmlHeaders
    });

    // With the jar on, HTML is never edge-cached: a login page carries a CSRF
    // token, and a cached copy would hand one visitor's token to the next.
    // .catch: a rejected put (e.g. the upstream sent Vary: *) must surface
    // only as a log line, never take the request down with it.
    if (cacheable && !jarOn) ctx.waitUntil(cache.put(cacheKey, response.clone()).catch(() => {}));
    return response;
}
function proxify(absoluteUrl, proxyOrigin) {
  return proxyOrigin + '/' + absoluteUrl;
}

// Page JS sometimes puts its own location.href into a query parameter
// (consent managers do: href=<relay>/https://www.bbc.com/news). The upstream
// server validates that against its registered domains and rejects the
// relay-wrapped form (400), so unwrap it back to the real URL before
// forwarding. Query string only; everything else is untouched.
function stripProxyFromQuery(parsed, proxyOrigin, pageOrigin) {
  if (!parsed.search) return parsed.href;
  // Nearly every request: the query never mentions the relay, so skip the
  // regex work below. (The relay host appears verbatim in both the plain and
  // the percent-encoded forms of its origin.)
  if (!parsed.search.includes(proxyOrigin.replace(/^https?:\/\//, ''))) return parsed.href;
  const esc = (v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const lowerHex = (v) => v.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
  const encWrapped = encodeURIComponent(proxyOrigin + '/');
  const encOrigin = encodeURIComponent(proxyOrigin);
  let search = parsed.search;
  // 1. A relay wrapper in front of an embedded real URL: drop the wrapper.
  for (const w of [encWrapped, lowerHex(encWrapped), proxyOrigin + '/']) {
    search = search.replace(new RegExp(esc(w) + '(?=https?(?::|%3[Aa]))', 'g'), '');
  }
  // 2. Any relay origin left over means the page's URL was a bare real path
  //    (real-path mode): swap it for the page's real origin.
  if (pageOrigin) {
    search = search.split(encOrigin).join(encodeURIComponent(pageOrigin));
    search = search.split(lowerHex(encOrigin)).join(encodeURIComponent(pageOrigin));
    search = search.split(proxyOrigin).join(pageOrigin);
  }
  if (search === parsed.search) return parsed.href;
  const u = new URL(parsed.href);
  u.search = search;
  return u.href;
}

// Headers we set ourselves, that leak the proxy's own domain if forwarded
// verbatim, or that are hop-by-hop/infra-only and meaningless upstream.
// Everything else the page/browser actually sent is forwarded as-is — an
// allowlist here would always be one custom header behind real-world sites
// (anti-abuse tokens, API versioning headers, CSRF tokens, etc); a denylist
// is far more robust. Cookies specifically are never forwarded raw (the
// cookie jar builds the Cookie header itself).
// The extra entries are client-identifying or loop-control headers that a
// proxy in front of the Worker may add: none of them mean anything upstream
// and several (True-Client-IP, X-Real-IP, the cf-geo set) would tell the target
// who the visitor is.
const DROP_HEADERS = new Set([
  'host', 'cookie', 'content-length', 'connection',
  'user-agent',
  'cf-connecting-ip', 'cf-ipcountry', 'cf-ray', 'cf-visitor', 'cf-worker',
  'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host',
  'true-client-ip', 'x-real-ip', 'forwarded', 'via', 'cdn-loop',
  'cf-connecting-ipv6', 'cf-pseudo-ipv4', 'cf-ipcity', 'cf-ipcontinent', 'cf-iplatitude', 'cf-iplongitude',
  'cf-region', 'cf-region-code', 'cf-postal-code', 'cf-timezone', 'cf-metro-code', 'cf-ew-via',
  'referer', 'origin' // handled specially below, not silently forwarded raw
]);

// Recovers the real target URL embedded in a proxy-origin header value
// (e.g. a Referer/Origin the browser set to our own domain), or null if the
// value isn't one of ours.
function recoverRealUrl(headerValue, proxyOrigin) {
  if (!headerValue) return null;
  try {
    const u = new URL(headerValue);
    if (u.origin !== proxyOrigin) return null;
    const embedded = u.pathname.slice(1);
    return /^https?:\/\//i.test(embedded) ? embedded : null;
  } catch {
    return null;
  }
}

function buildUpstreamHeaders(request, proxyOrigin, targetOrigin, pageCtxArg) {
  const headers = new Headers();
  // Forward the REAL browser's own User-Agent rather than a fixed spoofed
  // string. This request's Sec-Ch-Ua/Sec-Fetch-* headers (forwarded below,
  // since they're not in DROP_HEADERS) already reflect the real browser —
  // a substituted User-Agent that doesn't match them is an internal
  // inconsistency that bot-detection systems specifically look for. Only
  // fall back to a generic default if the client somehow sent none at all.
  const realUA = request.headers.get('User-Agent');
  headers.set('User-Agent', realUA || FALLBACK_USER_AGENT);
  // Accept-Encoding is NOT set here — the real browser's own value is
  // forwarded via the denylist loop below, for the same reason as
  // User-Agent above: a substituted value that doesn't match what a real
  // browser of that claimed identity would actually send is a detectable
  // inconsistency.

  for (const [name, value] of request.headers) {
    if (DROP_HEADERS.has(name.toLowerCase())) continue;
    headers.set(name, value);
  }

  // Referer carries a full path, so the real target can be recovered from
  // its content. Origin never carries a path (just scheme+host) — there's
  // nothing to recover from it, so when the browser sent one at all, set it
  // to the request's own known real target origin instead.
  // The page's real URL/origin (embedded Referer, or cookie for real-path
  // pages). A browser sends the PAGE's origin on cross-origin requests, which
  // media CDNs and CORS allow-lists check; fall back to the target's own
  // origin only when the page can't be determined.
  const pageCtx = pageCtxArg || resolvePageContext(request, proxyOrigin);
  if (pageCtx.referer) headers.set('Referer', pageCtx.referer);

  if (request.headers.get('Origin')) {
    headers.set('Origin', pageCtx.origin || targetOrigin);
  }

  // Sec-Fetch-Site describes how the request relates to the PAGE that made it.
  // The browser sees page and target both on the relay and sends same-origin
  // for everything; the real site would have said same-site or cross-site, and a
  // server (or a game's sitelock) that answers differently by it - "only when
  // embedded by our own portal" - would answer the relay's request wrongly.
  // 'none' (a navigation the person started) is left as it is.
  const sfs = headers.get('Sec-Fetch-Site');
  if (sfs && sfs !== 'none' && pageCtx.origin) {
    try {
      const pu = new URL(pageCtx.origin);
      const tu = new URL(targetOrigin);
      headers.set('Sec-Fetch-Site', pu.origin === tu.origin ? 'same-origin' : (siteOf(pu.hostname) === siteOf(tu.hostname) ? 'same-site' : 'cross-site'));
    } catch {
      // keep what the browser sent
    }
  }

  return headers;
}

// Above this, skip our own edge-cache write for a static asset (still gets
// browser-side Cache-Control either way) — see the asset-caching branch.
const ASSET_CACHE_SIZE_LIMIT = 20 * 1024 * 1024; // 20MB

// Only used on the rare request that arrives with no User-Agent at all (the
// normal path forwards the real browser's own UA — see buildUpstreamHeaders
// and handleWebSocketUpgrade). Must be a complete, correctly-formed string:
// the previous fallback was truncated to just "AppleWebKit/537.36" with no
// "(KHTML, like Gecko) Chrome/... Safari/..." suffix — no real browser has
// ever sent that fragment alone, and it's exactly the kind of malformed
// signature basic bot-detection checks for.
const FALLBACK_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Parses Retry-After as either delta-seconds or an HTTP-date, per spec.
// Returns null when absent or unparseable.
function parseRetryAfterMs(header) {
  if (!header) return null;
  const asInt = parseInt(header, 10);
  if (!Number.isNaN(asInt) && String(asInt) === header.trim()) return asInt * 1000;
  const asDate = Date.parse(header);
  if (!Number.isNaN(asDate)) return Math.max(0, asDate - Date.now());
  return null;
}

// Fails fast on a hung/stalled upstream rather than letting the request run
// indefinitely — bounded so a single slow connection can't quietly eat the
// Worker's whole execution budget. Only wraps the request itself; once a
// WebSocket handshake completes, the resulting socket lives independently
// of this signal and is unaffected by it. A timeout is reported as a readable
// error flagged relayTimeout, so callers can tell it from a connection blip.
async function fetchWithTimeout(url, init, timeoutMs) {
  const controller = new AbortController();
  const ms = timeoutMs || 20000;
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    return await fetch(url, Object.assign({}, init, { signal: controller.signal }));
  } catch (err) {
    if (controller.signal.aborted) {
      const e = new Error('The target did not answer within ' + Math.round(ms / 1000) + ' seconds.');
      e.relayTimeout = true;
      throw e;
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// One retry on transient network failure (DNS blip, connection reset) —
// not on HTTP error statuses, which are legitimate responses returned as-is
// either way. Only for GET/HEAD without a body: a ReadableStream can only be
// read once, and re-sending a POST (even a bodyless one) could act twice. A
// timed-out target is not retried either — a second 20 s wait rarely helps.
//
// Also adds a short, capped retry specifically for throttling responses
// (429/503) that include a short Retry-After — relevant for game traffic
// especially, since many concurrent relay users hitting the same game
// server can all appear to originate from Cloudflare's own IP ranges,
// making a real rate limit more likely to be hit than for ordinary
// browsing. Capped at 2s and one attempt so a single request can never
// stall for long chasing a throttle that isn't going to clear soon.
async function fetchUpstream(url, init, timeoutMs, opts) {
  const method = String(init.method || 'GET').toUpperCase();
  const retryable = !init.body && (method === 'GET' || method === 'HEAD');
  let response;
  try {
    response = await fetchWithTimeout(url, init, timeoutMs);
  } catch (err) {
    if (!retryable || err.relayTimeout) throw err;
    response = await fetchWithTimeout(url, init, timeoutMs);
  }

  if ((response.status === 429 || response.status === 503) && retryable) {
    const waitMs = parseRetryAfterMs(response.headers.get('Retry-After'));
    if (waitMs !== null && waitMs <= 2000) {
      await sleep(waitMs);
      try {
        response = await fetchWithTimeout(url, init, timeoutMs);
      } catch {
        // keep the original throttled response if the retry itself fails
      }
    }
  }

  // Game traffic (opts.retry5xx): one more try, shortly after, for a transient
  // server error or a Cloudflare edge status. Only for GET/HEAD without a body.
  if (opts && opts.retry5xx && retryable && TRANSIENT_STATUSES.has(response.status)) {
    await sleep(250);
    try {
      response = await fetchWithTimeout(url, init, timeoutMs);
    } catch {
      // keep the failed response; the caller shows its own error
    }
  }

  return response;
}
const TRANSIENT_STATUSES = new Set([500, 502, 503, 504, 520, 521, 522, 523, 524]);

// Content-types safe to cache aggressively client-side: static, commonly
// content-hashed, and re-requested often by proxied SPAs. Deliberately
// excludes video/audio (range-request/seeking behavior) and anything
// JSON/API-shaped (freshness matters). wasm is static by nature.
const STATIC_CACHE_TYPES = ['text/css', 'javascript', 'image/', 'font/', 'application/wasm'];
function isLongCacheable(contentType) {
  return STATIC_CACHE_TYPES.some((t) => contentType.includes(t));
}

// Response headers that must never reach the browser through the relay,
// because every proxied site shares the relay's ORIGIN:
//  - Strict-Transport-Security: a target's includeSubDomains/preload would pin
//    the relay's whole parent domain.
//  - Clear-Site-Data: would wipe the relay's own cookie jar and storage.
//  - Content-Security-Policy(-Report-Only), X-Frame-Options: written for the
//    target's origin; on a script/worker/document served from the relay they
//    only break it.
//  - Link: carries raw preload/preconnect URLs that bypass the relay.
//  - Report-To, Reporting-Endpoints, NEL, Alt-Svc, Expect-CT, Public-Key-Pins:
//    reporting/transport hints about the target's host, meaningless here.
//  - Referrer-Policy: strips the Referer from this file's own subrequests,
//    which the server-side escape recovery depends on.
const UNSAFE_RESPONSE_HEADERS = [
  'referrer-policy', 'strict-transport-security', 'clear-site-data',
  'content-security-policy', 'content-security-policy-report-only', 'x-frame-options',
  'link', 'report-to', 'reporting-endpoints', 'nel', 'alt-svc',
  'expect-ct', 'public-key-pins', 'public-key-pins-report-only'
];

// Removes headers from a passthrough response. Only re-wraps — a cheap
// header copy; the body stream passes through untouched — when one of them is
// actually present, so the zero-copy passthrough stays zero-copy. NOTE: a
// re-wrapped Response has an empty .url; callers capture upstream.url first.
function stripResponseHeaders(response, names) {
  let present = false;
  for (const n of names) {
    if (response.headers.has(n)) { present = true; break; }
  }
  if (!present) return response;
  try {
    const headers = new Headers(response.headers);
    for (const n of names) headers.delete(n);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  } catch {
    return response;
  }
}

// WebAssembly.instantiateStreaming requires the exact type application/wasm;
// plenty of game CDNs serve .wasm as octet-stream or text/plain.
function fixWasmType(response, pathname) {
  if (response.status !== 200 || !/\.wasm$/i.test(pathname)) return response;
  if (/application\/wasm/i.test(response.headers.get('Content-Type') || '')) return response;
  try {
    const headers = new Headers(response.headers);
    headers.set('Content-Type', 'application/wasm');
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  } catch {
    return response;
  }
}

// Target-issued Set-Cookie headers land on the proxy's OWN origin when
// passed through to the browser — where any other proxied page can read
// them via document.cookie, since everything shares this origin. And since
// cookies are never forwarded upstream, they're never used for anything
// either. Strip on every non-HTML path (the HTML path already rebuilds its
// headers from scratch). Only re-wraps when a Set-Cookie is actually
// present, so the streaming passthrough is untouched otherwise.
function stripSetCookie(response) {
  if (!response.headers.has('Set-Cookie')) return response;
  try {
    const headers = new Headers(response.headers);
    headers.delete('Set-Cookie');
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  } catch {
    return response; // fall back to today's behavior rather than fail the request
  }
}

// Known search-engine data endpoints — the actual result payload, not the
// page shell. Confirmed for DuckDuckGo by inspecting its response directly;
// add others here once their equivalent endpoint is identified the same way
// (this list is deliberately small and explicit, not a guess).
const SEARCH_DATA_HOSTS = new Set(['links.duckduckgo.com']);

// Image hosts that appear inside search-data payloads. These must NOT be
// pre-wrapped by rewriteEmbeddedUrls: the client-side attribute hooks proxy
// them when the page sets them on an element, and DDG's own page JS wraps
// the raw thumbnail URL into its external-content.duckduckgo.com/iuv/?u=
// image proxy — which can't fetch a relay-wrapped inner URL.
const REWRITE_SKIP_HOSTS = /(^|\.)mm\.bing\.net$|^external-content\.duckduckgo\.com$/i;

// Rewrites embedded absolute URLs in a search-data response's raw text,
// before the page's own JS ever parses it. Handles both plain
// (https://example.com) and JSON-escaped (https:\/\/example.com) forms,
// since these payloads are commonly JSONP-wrapped JSON — re-escaping the
// result the same way the match was found, so the surrounding JSON's own
// escaping convention stays consistent for whatever later parses it.
function rewriteEmbeddedUrls(text, baseUrl, proxyOrigin) {
  return text.replace(/https?:(?:\\\/|[^\s"'\\])+/g, (match) => {
    try {
      const wasEscaped = match.indexOf('\\/') !== -1;
      const unescaped = match.replace(/\\\//g, '/');
      const abs = new URL(unescaped, baseUrl).href;
      if (REWRITE_SKIP_HOSTS.test(new URL(abs).hostname)) return match;
      const proxied = proxyOrigin + '/' + abs;
      return wasEscaped ? proxied.replace(/\//g, '\\/') : proxied;
    } catch {
      return match;
    }
  });
}

// ---- Streaming manifests ------------------------------------------------------
// An HLS playlist (.m3u8) or DASH manifest (.mpd) lists the media files a player
// then fetches itself. Relative entries resolve against the (proxied) manifest URL
// and need nothing, but an ABSOLUTE entry would be fetched directly from the CDN,
// around the relay (showing the visitor's address, and failing hotlink checks that
// expect the page's Referer), and a ROOT-relative one would escape to the relay's
// root. Those are rewritten to the relay; plain relative ones are left alone.
const MANIFEST_MAX_BYTES = 2 * 1024 * 1024;

function isHlsPlaylist(contentType, pathname) {
  return /mpegurl/i.test(contentType) || /\.m3u8$/i.test(pathname);
}

function isDashManifest(contentType, pathname) {
  return /dash\+xml/i.test(contentType) || /\.mpd$/i.test(pathname);
}

function proxifyMediaUri(u, baseUrl, proxyOrigin) {
  const t = String(u).trim();
  if (!t || /^(data|blob):/i.test(t) || t.charAt(0) === '#') return u;
  if (!/^(https?:)?\/\//i.test(t) && t.charAt(0) !== '/') return u;
  if (t.indexOf(proxyOrigin + '/') === 0) return u;
  try {
    return proxyOrigin + '/' + new URL(t, baseUrl).href;
  } catch {
    return u;
  }
}

function rewriteHlsPlaylist(text, baseUrl, proxyOrigin, blockAds) {
  if (blockAds) {
    // Only skip external interstitials whose asset comes from a known ad host.
    text = text.split(/\r?\n/).filter(line => {
      if (!line.startsWith('#EXT-X-DATERANGE:') || !/(?:[:,])CLASS="com\.apple\.hls\.interstitial"(?:,|$)/.test(line)) return true;
      const asset = /(?:[:,])X-ASSET-(?:URI|LIST)="([^"]+)"/.exec(line);
      if (!asset) return true;
      try {
        const host = new URL(asset[1], baseUrl).hostname;
        return !(WEB_AD_HOSTS.test(host) || shieldHosts.has(host));
      } catch { return true; }
    }).join('\n');
  }
  return text.split(/\r?\n/).map((line) => {
    if (!line) return line;
    if (line.charAt(0) === '#') {
      return line.replace(/URI="([^"]*)"/g, (m, u) => 'URI="' + proxifyMediaUri(u, baseUrl, proxyOrigin) + '"');
    }
    return proxifyMediaUri(line, baseUrl, proxyOrigin);
  }).join('\n');
}

function rewriteDashManifest(text, baseUrl, proxyOrigin) {
  return text
    .replace(/(<BaseURL\b[^>]*>)([^<]*)(<\/BaseURL>)/g, (m, open, u, close) => open + proxifyMediaUri(u, baseUrl, proxyOrigin) + close)
    .replace(/\b(media|initialization|sourceURL|index)="([^"]*)"/g, (m, attr, u) => attr + '="' + proxifyMediaUri(u, baseUrl, proxyOrigin) + '"');
}

// Major search engines wrap result links in a server-side click-tracking
// redirect that serves an interstitial page whose own JS then navigates
// onward — commonly via a direct, unpatchable location assignment straight
// to the real external destination, which escapes the proxy entirely
// (window.location can't be intercepted from page JS, and the resulting
// request never reaches this Worker to be recovered server-side).
// Decoding the real destination here and linking straight to it skips the
// interstitial, and its escape, altogether. Falls through to the tracking
// URL unchanged if no known pattern matches — never breaks a link.
// Cheap pre-check: a tracking redirect has /ck/a, /url or /l as a whole path
// segment, so anything else (nearly every link) skips the URL parse below.
const TRACKING_HINT = /(^|\/)ck\/a(\?|#|$)|(^|\/)url(\?|#|$)|(^|\/)l(\/|\?|#|$)|\/RU=/i;

function decodeTrackingRedirect(rawValue, baseUrl) {
  if (!TRACKING_HINT.test(rawValue)) return null;
  let u;
  try {
    u = new URL(rawValue, baseUrl);
  } catch {
    return null;
  }

  // Bing: /ck/a?...&u=a1<base64url, unpadded>...
  if (/\/ck\/a$/i.test(u.pathname)) {
    const encoded = u.searchParams.get('u');
    if (encoded && encoded.slice(0, 2) === 'a1') {
      try {
        let b64 = encoded.slice(2).replace(/-/g, '+').replace(/_/g, '/');
        while (b64.length % 4 !== 0) b64 += '=';
        const decoded = atob(b64);
        if (/^https?:\/\//i.test(decoded)) return decoded;
      } catch {
        // fall through
      }
    }
    return null;
  }

  // Google: /url?q=<url-encoded destination>
  if (/^\/url$/i.test(u.pathname) && /(^|\.)google\.[a-z.]+$/i.test(u.hostname)) {
    const q = u.searchParams.get('q') || u.searchParams.get('url');
    if (q && /^https?:\/\//i.test(q)) return q;
    return null;
  }

  // Yahoo: r.search.yahoo.com/.../RU=<url-encoded destination>/RK=...
  if (/(^|\.)search\.yahoo\.com$/i.test(u.hostname)) {
    const ym = /\/RU=([^\/]+)/.exec(u.pathname);
    if (ym) {
      try {
        const yd = decodeURIComponent(ym[1]);
        if (/^https?:\/\//i.test(yd)) return yd;
      } catch {
        // fall through
      }
    }
    return null;
  }

  // DuckDuckGo: /l/?uddg=<url-encoded destination>
  if (/^\/l\/?$/i.test(u.pathname) && /(^|\.)duckduckgo\.com$/i.test(u.hostname)) {
    const uddg = u.searchParams.get('uddg');
    if (uddg && /^https?:\/\//i.test(uddg)) return uddg;
    return null;
  }

  return null;
}
// The page's base URL is the same for every link on it: parse it once.
const BASE_URL_CACHE = new Map();
function baseUrlObject(baseUrl) {
  let u = BASE_URL_CACHE.get(baseUrl);
  if (!u) {
    u = new URL(baseUrl);
    if (BASE_URL_CACHE.size >= 16) BASE_URL_CACHE.clear();
    BASE_URL_CACHE.set(baseUrl, u);
  }
  return u;
}

function resolveAndProxy(value, baseUrl, proxyOrigin) {
  if (value === null || value === undefined) return null;
  // An empty src/href must not resolve to the page itself (<img src=""> would
  // otherwise request the page's own HTML as an image).
  if (!value.trim()) return null;
  if (/^(javascript|data|mailto|tel|#)/i.test(value)) return null;
  // Already a fully-proxied URL echoed back into the markup (and the
  // injected <base>): re-wrapping would corrupt it beyond recovery.
  if (proxyOrigin && value.indexOf(proxyOrigin + '/http') === 0) return value;
  try {
    const base = baseUrlObject(baseUrl);
    const target = decodeTrackingRedirect(value, base) || value;
    const abs = new URL(target, base).href;
    return proxify(abs, proxyOrigin);
  } catch {
    return null;
  }
}

// Mobile/data win: decode images off the main thread by default. Only set
// when absent, so a site managing decoding (or prioritizing an LCP hero
// image via fetchpriority) is left exactly as it authored it.
class ImgDecodingRewriter {
  element(el) {
    if (!el.hasAttribute('decoding') && !el.hasAttribute('fetchpriority')) el.setAttribute('decoding', 'async');
  }
}

class AttrRewriter {
  constructor(attr, baseUrl, proxyOrigin) {
    this.attr = attr;
    this.baseUrl = baseUrl;
    this.proxyOrigin = proxyOrigin;
  }
  element(el) {
    const val = el.getAttribute(this.attr);
    const newVal = resolveAndProxy(val, this.baseUrl, this.proxyOrigin);
    if (newVal) el.setAttribute(this.attr, newVal);
  }
}

// GET forms strip any existing query string from `action` on submit, so a
// proxied action gets clobbered by the form's own fields. Instead, stash the
// resolved real target URL and let injected JS build the request.
class FormRewriter {
  constructor(baseUrl, proxyOrigin) {
    this.baseUrl = baseUrl;
    this.proxyOrigin = proxyOrigin;
  }
  element(el) {
    const actionVal = el.getAttribute('action') || '';
    let abs;
    try {
      abs = new URL(actionVal, this.baseUrl).href;
    } catch {
      abs = this.baseUrl;
    }
    el.setAttribute('data-proxy-target', abs);
    // A POST form (a login, above all) must submit THROUGH the relay: left
    // alone, a relative action lands on the bare relay origin and an absolute
    // one goes straight to the real site, skipping the relay and its cookies.
    // (An empty action posts to the page's own URL, which is already ours.)
    const method = (el.getAttribute('method') || 'get').toLowerCase();
    const trimmed = actionVal.trim();
    if (method !== 'get' && method !== 'dialog' && trimmed && !/^(javascript|data|mailto|tel|#)/i.test(trimmed)) {
      try {
        el.setAttribute('action', proxify(abs, this.proxyOrigin));
      } catch {
        // leave the action alone
      }
    }
  }
}

class SrcsetRewriter {
  constructor(baseUrl, proxyOrigin) {
    this.baseUrl = baseUrl;
    this.proxyOrigin = proxyOrigin;
  }
  element(el) {
    const val = el.getAttribute('srcset');
    if (!val) return;
    const rewritten = val
      .split(',')
      .map((part) => {
        const trimmed = part.trim();
        const spaceIdx = trimmed.search(/\s/);
        const u = spaceIdx === -1 ? trimmed : trimmed.slice(0, spaceIdx);
        const descriptor = spaceIdx === -1 ? '' : trimmed.slice(spaceIdx).trim();
        const proxied = resolveAndProxy(u, this.baseUrl, this.proxyOrigin);
        if (!proxied) return trimmed;
        return descriptor ? `${proxied} ${descriptor}` : proxied;
      })
      .join(', ');
    el.setAttribute('srcset', rewritten);
  }
}

// <meta http-equiv="refresh" content="N;url=..."> is a real HTML redirect
// mechanism, distinct from an HTTP 3xx response and untouched by any other
// rewriter — a page using it to redirect would otherwise send the browser
// straight to the real, un-proxied destination.
class MetaRefreshRewriter {
  constructor(baseUrl, proxyOrigin) {
    this.baseUrl = baseUrl;
    this.proxyOrigin = proxyOrigin;
  }
  element(el) {
    const httpEquiv = el.getAttribute('http-equiv');
    if (!httpEquiv || httpEquiv.toLowerCase() !== 'refresh') return;
    const content = el.getAttribute('content');
    if (!content) return;
    const match = content.match(/^(\s*[\d.]*\s*;\s*url\s*=\s*)(.+)$/i);
    if (!match) return;
    const [, prefix, rawUrl] = match;
    const cleanUrl = rawUrl.trim().replace(/^['"]|['"]$/g, '');
    const proxied = resolveAndProxy(cleanUrl, this.baseUrl, this.proxyOrigin);
    if (proxied) el.setAttribute('content', prefix + proxied);
  }
}

// A restrictive referrer policy (DuckDuckGo ships <meta name="referrer"
// content="origin">, sending only the bare origin on subsequent requests,
// not the path) silently breaks the server-side recovery in fetch() that
// depends on the FULL Referer path to reconstruct a lost embedded target —
// exactly what caused DDG's own tab navigation (All -> Images/Videos/News)
// to drop the embedded duckduckgo.com. Forcing "unsafe-url" here isn't a
// new privacy exposure specific to this proxy: every request already goes
// through this Worker regardless, and it's same-origin (browser-to-proxy)
// either way, which the DEFAULT policy already sends in full — this just
// stops the target site's own override from breaking that.
class MetaReferrerRewriter {
  element(el) {
    const name = (el.getAttribute('name') || '').toLowerCase();
    const httpEquiv = (el.getAttribute('http-equiv') || '').toLowerCase();
    if (name === 'referrer' || httpEquiv === 'referrer-policy') {
      el.setAttribute('content', 'unsafe-url');
    }
  }
}

// A <meta http-equiv="Content-Security-Policy"> is the in-markup twin of the
// CSP header the relay already drops from every response. Left in, it is
// evaluated against the RELAY'S origin: its script-src/connect-src/img-src
// host lists (written for the real site) block the proxied copies of the same
// scripts, images and XHRs. Registered last among the meta[http-equiv]
// handlers so the other two have already looked at the element.
class MetaCspRemover {
  element(el) {
    const httpEquiv = (el.getAttribute('http-equiv') || '').toLowerCase();
    if (httpEquiv === 'content-security-policy' || httpEquiv === 'content-security-policy-report-only') {
      el.remove();
    }
  }
}

// Makes directory-relative references from JS-created/dynamic content (never
// seen by HTMLRewriter, since it only runs on the initial HTML response)
// resolve against the *proxied* current page instead of escaping to the
// proxy's own root.
class BaseTagInjector {
  constructor(proxiedBase) {
    this.proxiedBase = proxiedBase;
  }
  element(el) {
    // proxiedBase is target-controlled (it's upstream.url — the final
    // redirect destination). URL normalization percent-encodes quotes, so
    // breakout *shouldn't* be reachable — but don't rely on that implicitly:
    // escape before interpolating into markup.
    el.prepend(`<base href="${escapeHtml(this.proxiedBase)}">`, { html: true });
  }
}

// The injected client script is the same for every page of a deployment, so it
// is built and minified once per isolate and served as a static, immutable file
// (INJECT_PATH, versioned by content hash) instead of being inlined into every
// HTML page. Minifying strips full-line comments and indentation - about 45% of
// the source. It never touches a line that does not start with `//`, and the
// script contains no multi-line string or block comment, so it cannot change
// what the code does.
const INJECT_CACHE = new Map();

function minifyInjected(code) {
  return code.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('//')).join('\n');
}

async function getInjected(proxyOrigin, cookieJar) {
  const key = proxyOrigin + '|' + (cookieJar ? 1 : 0);
  let hit = INJECT_CACHE.get(key);
  if (hit) return hit;
  const text = minifyInjected(buildInjectedScript(proxyOrigin, cookieJar));
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  const ver = Array.from(new Uint8Array(digest)).slice(0, 8).map((b) => b.toString(16).padStart(2, '0')).join('');
  hit = { text, ver };
  if (INJECT_CACHE.size >= 8) INJECT_CACHE.clear();
  INJECT_CACHE.set(key, hit);
  return hit;
}

// Per-page settings travel in a tiny inline config script (real path for
// real-path mode, and the game-context flag); everything else is the shared,
// cacheable file. If an inline script is ever blocked the file falls back to
// normal mode, so a failure here costs a feature, never the page.
class ScriptInjector {
  constructor(proxyOrigin, realPath, gameMode, ver, lean, flags) {
    this.proxyOrigin = proxyOrigin;
    this.realPath = realPath || '';
    this.gameMode = !!gameMode;
    this.ver = ver;
    this.lean = !!lean;
    this.rtc = !!(flags && flags.rtc);
    this.iso = !!(flags && flags.iso);
    this.blockAds = !(flags && flags.ads) && (!this.gameMode || GAME_BLOCK_ADS);
  }
  element(el) {
    const cfg = 'window.__relayCfg={p:' + JSON.stringify(this.realPath).replace(/</g, '\\u003c') +
      ',g:' + (this.gameMode ? 1 : 0) + ',l:' + (this.lean ? 1 : 0) + ',r:' + (this.rtc ? 1 : 0) + ',i:' + (this.iso ? 1 : 0) + '};';
    const src = this.proxyOrigin + INJECT_PATH + '?v=' + this.ver;
    const bannerStyle = this.blockAds ? '<style>img[src*=".trafficjunky.net/creative/"],img[src*=".trafficjunky.com/creative/"],img[src*=".trafficjunky.net/"][src*="/creative/"],a:has(>img[src*=".trafficjunky.net/"][src*="/creative/"]){display:none!important}</style>' : '';
    el.prepend((this.blockAds ? AD_SLOT_STYLE + '<script>(' + recordShieldBlocks.toString() + ')()</script>' : '') + bannerStyle + '<script>' + cfg + '</script><script src="' + escapeHtml(src) + '"></script>', { html: true });
  }
}
// The client script itself. Returns plain JavaScript (no <script> tags): it is
// served as a file from INJECT_PATH. It is a template literal, so every
// backslash in a regex or string below is written twice (\\/ etc.).
function buildInjectedScript(proxyOrigin, cookieJar) {
  return `
    (function() {
      var proxyOrigin = '${proxyOrigin}';
      // Per-page settings from the small inline config script the server puts in
      // front of this file (see ScriptInjector). Missing = normal mode.
      // Real-path mode (see MODE_COOKIE on the server). Empty = normal mode.
      var relaySpoofPath = String((self.__relayCfg && self.__relayCfg.p) || "");
      var relaySpoofReal = '';
      var orbitStorage;
      try { orbitStorage = window.localStorage; } catch (e) {}
      // Game context (see GAME_MODE on the server): keeps the relay's debug
      // button from covering a game unless debug mode is on.
      var relayGame = !!(self.__relayCfg && self.__relayCfg.g);
      // Lean mode: this document hosts a game itself (see GAME_FRAME_HOSTS), so
      // the DOM mutation watcher is not started.
      var relayLean = !!(self.__relayCfg && self.__relayCfg.l);
      // WebRTC protection (Settings -> Privacy): see the RTCPeerConnection patch.
      var relayRtc = !!(self.__relayCfg && self.__relayCfg.r);
      // Storage isolation (Settings -> Privacy and sign-ins).
      var relayIso = !!(self.__relayCfg && self.__relayCfg.i);
      // Cookie jar (see COOKIE_JAR on the server): document.cookie is replaced
      // by a shim over the jar cookies. Everything in this script that needs
      // the page's REAL cookie string (the relay's own debug and context
      // cookies) goes through these two native accessors.
      var relayJarOn = ${cookieJar ? 'true' : 'false'};
      var relayCookieDesc = null;
      try { relayCookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie'); } catch (e) {}
      function relayRawCookie() {
        try { return relayCookieDesc && relayCookieDesc.get ? relayCookieDesc.get.call(document) : document.cookie; } catch (e) { return ''; }
      }
      function relayRawCookieSet(v) {
        try { if (relayCookieDesc && relayCookieDesc.set) relayCookieDesc.set.call(document, v); else document.cookie = v; } catch (e) {}
      }

      if ('serviceWorker' in navigator) {
        // updateViaCache:'none' — SW update checks must never be served from
        // the HTTP cache, or a redeploy could go unseen for its whole TTL.
        navigator.serviceWorker.register('${SW_PATH}', { updateViaCache: 'none' }).catch(function() {});

        // Block the TARGET site's own Service Worker registration attempts.
        // A foreign site's SW can't function correctly under our proxied
        // URL scheme (its internal relative references assume the real
        // site's own paths), and if it takes over fetch handling on this
        // origin, its requests start failing — which is exactly the
        // trigger many sites use to show a "you're offline" fallback UI.
        navigator.serviceWorker.register = function() {
          return Promise.reject(new Error('Service Worker registration disabled by orbit.'));
        };
      }

      // Some sites gate an offline UI directly off navigator.onLine rather
      // than (or in addition to) a failed request — force it true so a
      // real network failure elsewhere doesn't get misread as "offline"
      // when the actual browser connection is fine.
      try {
        Object.defineProperty(navigator, 'onLine', { value: true, configurable: true });
      } catch (e) {}
      // The page is told it is online (above); an 'offline' EVENT - one flaky moment
      // on the visitor's own connection - would still make an app such as YouTube
      // lay "You're offline" over a page that is working. It is stopped before the
      // page's own listeners see it.
      try {
        window.addEventListener('offline', function(e) { e.stopImmediatePropagation(); }, true);
      } catch (e) {}

      // document.baseURI is "<proxyOrigin>/<realAbsoluteUrl>" (see
      // BaseTagInjector). Strip the proxy prefix to recover the real
      // target's current URL, so we can resolve references (including
      // root-relative ones the browser can't handle via <base> alone)
      // against the REAL site, then wrap the result ourselves.
      function realBase() {
        var prefix = proxyOrigin + '/';
        if (document.baseURI.indexOf(prefix) === 0) {
          var baseRest = document.baseURI.slice(prefix.length);
          // Real-path mode, before our <base> is parsed: the document URL is a
          // bare real path, so fall back to the real URL captured at startup.
          if (relaySpoofReal && !/^https?:\\/\\//i.test(baseRest)) return relaySpoofReal;
          return baseRest;
        }
        return document.baseURI;
      }

      if (relaySpoofPath) {
        try {
          // Capture the real URL BEFORE changing the address bar.
          relaySpoofReal = realBase();
          history.replaceState(history.state, '', relaySpoofPath + location.hash);
          relayRawCookieSet('__relay_ctx=' + encodeURIComponent(new URL(relaySpoofReal).origin) +
            '; path=/; max-age=86400; samesite=lax; secure');
        } catch (e) {
          relaySpoofPath = '';
        }
      }

      // --- Storage isolation (opt-in) --------------------------------------
      // Every proxied site lives on the relay's origin, so they all share one
      // localStorage, sessionStorage, IndexedDB and cache storage: two sites that use
      // the same key overwrite each other, and one can read another's tokens. With
      // isolation on, each real origin gets its own namespace, applied by prefixing
      // keys and database / cache names. Storage the relay itself needs (its debug
      // log, the navigation guard counter) is read through relayNativeSession,
      // captured BEFORE the replacement.
      var relayNativeSession = null;
      try { relayNativeSession = window.sessionStorage; } catch (e) {}
      try {
        if (relayIso) {
          var relayNsOrigin = '';
          try { relayNsOrigin = new URL(realBase()).origin; } catch (e) {}
          if (relayNsOrigin) {
            var relayNs = '__rs:' + relayNsOrigin + '|';
            var relayWrapStorage = function(nat) {
              var keysOf = function() {
                var out = [];
                for (var i = 0; i < nat.length; i++) {
                  var k = nat.key(i);
                  if (k !== null && k.indexOf(relayNs) === 0) out.push(k.slice(relayNs.length));
                }
                return out;
              };
              var api = {
                getItem: function(k) { return nat.getItem(relayNs + k); },
                setItem: function(k, v) { nat.setItem(relayNs + k, v); },
                removeItem: function(k) { nat.removeItem(relayNs + k); },
                clear: function() { var ks = keysOf(); for (var i = 0; i < ks.length; i++) nat.removeItem(relayNs + ks[i]); },
                key: function(i) { var ks = keysOf(); return i >= 0 && i < ks.length ? ks[i] : null; }
              };
              return new Proxy(api, {
                get: function(t, p) {
                  if (p === 'length') return keysOf().length;
                  if (typeof p === 'symbol') return p === Symbol.toStringTag ? 'Storage' : undefined;
                  if (Object.prototype.hasOwnProperty.call(api, p)) return api[p];
                  var v = nat.getItem(relayNs + p);
                  return v === null ? undefined : v;
                },
                set: function(t, p, v) { if (typeof p === 'string') nat.setItem(relayNs + p, v); return true; },
                deleteProperty: function(t, p) { if (typeof p === 'string') nat.removeItem(relayNs + p); return true; },
                has: function(t, p) {
                  return typeof p === 'string' && (p === 'length' || Object.prototype.hasOwnProperty.call(api, p) || nat.getItem(relayNs + p) !== null);
                },
                ownKeys: function() { return keysOf(); },
                getOwnPropertyDescriptor: function(t, p) {
                  if (typeof p !== 'string') return undefined;
                  var v = nat.getItem(relayNs + p);
                  return v === null ? undefined : { value: v, writable: true, enumerable: true, configurable: true };
                }
              });
            };
            ['localStorage', 'sessionStorage'].forEach(function(name) {
              try {
                var nat = window[name];
                var wrapped = relayWrapStorage(nat);
                Object.defineProperty(window, name, { get: function() { return wrapped; }, configurable: true, enumerable: true });
              } catch (e) {}
            });
            var relayDbName = function(n) { return relayNs + String(n); };
            var relayDbStrip = function(n) { return typeof n === 'string' && n.indexOf(relayNs) === 0 ? n.slice(relayNs.length) : n; };
            try {
              if (window.IDBFactory && IDBFactory.prototype) {
                var idbOpen = IDBFactory.prototype.open;
                var idbDelete = IDBFactory.prototype.deleteDatabase;
                var idbList = IDBFactory.prototype.databases;
                IDBFactory.prototype.open = function(name) {
                  var a = Array.prototype.slice.call(arguments);
                  a[0] = relayDbName(name);
                  return idbOpen.apply(this, a);
                };
                IDBFactory.prototype.deleteDatabase = function(name) {
                  var a = Array.prototype.slice.call(arguments);
                  a[0] = relayDbName(name);
                  return idbDelete.apply(this, a);
                };
                if (idbList) {
                  IDBFactory.prototype.databases = function() {
                    return idbList.call(this).then(function(list) {
                      return list.filter(function(d) { return d && typeof d.name === 'string' && d.name.indexOf(relayNs) === 0; })
                        .map(function(d) { return { name: relayDbStrip(d.name), version: d.version }; });
                    });
                  };
                }
              }
              if (window.IDBDatabase && IDBDatabase.prototype) {
                var dbNameDesc = Object.getOwnPropertyDescriptor(IDBDatabase.prototype, 'name');
                if (dbNameDesc && dbNameDesc.get) {
                  Object.defineProperty(IDBDatabase.prototype, 'name', {
                    get: function() { return relayDbStrip(dbNameDesc.get.call(this)); },
                    configurable: true,
                    enumerable: dbNameDesc.enumerable
                  });
                }
              }
            } catch (e) {}
            try {
              if (window.CacheStorage && CacheStorage.prototype) {
                ['open', 'has', 'delete'].forEach(function(m) {
                  var orig = CacheStorage.prototype[m];
                  if (typeof orig !== 'function') return;
                  CacheStorage.prototype[m] = function(name) {
                    var a = Array.prototype.slice.call(arguments);
                    a[0] = relayDbName(name);
                    return orig.apply(this, a);
                  };
                });
                var cacheKeys = CacheStorage.prototype.keys;
                if (cacheKeys) {
                  CacheStorage.prototype.keys = function() {
                    return cacheKeys.call(this).then(function(ks) {
                      return ks.filter(function(k) { return k.indexOf(relayNs) === 0; }).map(relayDbStrip);
                    });
                  };
                }
                var cacheMatch = CacheStorage.prototype.match;
                if (cacheMatch) {
                  CacheStorage.prototype.match = function(req, opts) {
                    if (opts && opts.cacheName) opts = Object.assign({}, opts, { cacheName: relayDbName(opts.cacheName) });
                    return cacheMatch.call(this, req, opts);
                  };
                }
              }
            } catch (e) {}
          }
        }
      } catch (e) {}

      // --- Cookie jar: document.cookie shim --------------------------------
      // The Worker keeps each site's cookies as one relay cookie per upstream
      // cookie (see COOKIE_JAR). A page's own JavaScript still expects
      // document.cookie to hold ITS cookies, so reads return the script-visible
      // ones for this page's real host and writes update that cookie. HttpOnly
      // cookies live under a different name prefix this script never reads. The
      // name scheme, record format and base64url codec must match the Worker's
      // exactly.
      function relayB64Enc(str) {
        return btoa(unescape(encodeURIComponent(str))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
      }
      function relayB64Dec(b) {
        var t = String(b).replace(/-/g, '+').replace(/_/g, '/');
        while (t.length % 4) t += '=';
        return decodeURIComponent(escape(atob(t)));
      }
      function relayPathMatch(reqPath, cp) {
        if (reqPath === cp) return true;
        if (reqPath.indexOf(cp) !== 0) return false;
        return cp.charAt(cp.length - 1) === '/' || reqPath.charAt(cp.length) === '/';
      }
      function relayJarName(key, path, name) {
        return '__rj_s.' + relayB64Enc(key) + '.' + relayB64Enc(path) + '.' + relayB64Enc(name);
      }
      function relayJarRecords() {
        var out = [];
        var parts = relayRawCookie().split(';');
        for (var i = 0; i < parts.length; i++) {
          var c = parts[i].trim();
          var eq = c.indexOf('=');
          if (eq <= 0 || c.indexOf('__rj_s.') !== 0) continue;
          var seg = c.slice(0, eq).split('.');
          if (seg.length !== 4) continue;
          try {
            var v = JSON.parse(relayB64Dec(c.slice(eq + 1)));
            out.push({ key: relayB64Dec(seg[1]), path: relayB64Dec(seg[2]), name: relayB64Dec(seg[3]),
              value: String(v[0]), exp: v[1] || 0, secure: v[2], hostOnly: v[3] });
          } catch (e) {}
        }
        return out;
      }
      function relayJarWrite(key, path, name, rec) {
        var cname = relayJarName(key, path, name);
        var secure = location.protocol === 'https:' ? '; Secure' : '';
        if (!rec) {
          relayRawCookieSet(cname + '=; Path=/; Max-Age=0' + secure);
          return;
        }
        var value = relayB64Enc(JSON.stringify([rec.value, rec.exp, rec.secure, rec.hostOnly, rec.sameSite]));
        if (cname.length + value.length + 3 > 3800) return;
        relayRawCookieSet(cname + '=' + value + '; Path=/; SameSite=Lax' + secure +
          (rec.exp ? '; Max-Age=' + Math.max(1, Math.floor((rec.exp - Date.now()) / 1000)) : ''));
      }
      function relayCookieGet() {
        var u = new URL(realBase());
        var host = u.hostname.toLowerCase();
        var path = u.pathname || '/';
        var https = u.protocol === 'https:';
        var now = Date.now();
        var recs = relayJarRecords();
        var picked = [];
        for (var i = 0; i < recs.length; i++) {
          var r = recs[i];
          if (!(host === r.key || host.slice(-(r.key.length + 1)) === '.' + r.key)) continue;
          if (r.key !== host && r.key.indexOf('.') < 0) continue;
          if (r.exp && r.exp <= now) continue;
          if (r.hostOnly && host !== r.key) continue;
          if (r.secure && !https) continue;
          if (!relayPathMatch(path, r.path)) continue;
          picked.push(r);
        }
        picked.sort(function(a, b) { return b.path.length - a.path.length; });
        return picked.map(function(r) { return r.name + '=' + r.value; }).join('; ');
      }
      function relayCookieSet(str) {
        var parts = String(str).split(';');
        var first = parts.shift() || '';
        var eq = first.indexOf('=');
        if (eq <= 0) return;
        var name = first.slice(0, eq).trim();
        var value = first.slice(eq + 1).trim();
        if (!name) return;
        var u = new URL(realBase());
        var host = u.hostname.toLowerCase();
        var domain = '', path = '', maxAge = null, expires = null, secure = false, sameSite = 1;
        for (var i = 0; i < parts.length; i++) {
          var p = parts[i];
          var j = p.indexOf('=');
          var k = (j < 0 ? p : p.slice(0, j)).trim().toLowerCase();
          var v = j < 0 ? '' : p.slice(j + 1).trim();
          if (k === 'domain') domain = v;
          else if (k === 'path') path = v;
          else if (k === 'max-age') { var n = parseInt(v, 10); if (!isNaN(n)) maxAge = n; }
          else if (k === 'expires') expires = v;
          else if (k === 'secure') secure = true;
          else if (k === 'samesite') { var sv = v.toLowerCase(); sameSite = sv === 'none' ? 0 : sv === 'strict' ? 2 : 1; }
        }
        var key = host, hostOnly = 1;
        if (domain) {
          var d = domain.replace(/^\\./, '').toLowerCase();
          if (!(host === d || host.slice(-(d.length + 1)) === '.' + d)) return;
          if (d !== host && d.indexOf('.') < 0) return;
          key = d;
          hostOnly = 0;
        }
        if (!path || path.charAt(0) !== '/') {
          var pp = u.pathname || '/';
          var idx = pp.lastIndexOf('/');
          path = idx <= 0 ? '/' : pp.slice(0, idx);
        }
        if (secure && u.protocol !== 'https:') return;
        var now = Date.now();
        var del = false, exp = 0;
        if (maxAge !== null) {
          if (maxAge <= 0) del = true; else exp = now + Math.min(maxAge * 1000, 400 * 24 * 3600 * 1000);
        } else if (expires) {
          var t = Date.parse(expires);
          if (!isNaN(t)) { if (t <= now) del = true; else exp = Math.min(t, now + 400 * 24 * 3600 * 1000); }
        }
        relayJarWrite(key, path, name, del ? null : { value: value, exp: exp, secure: secure ? 1 : 0, hostOnly: hostOnly, sameSite: sameSite });
      }
      if (relayJarOn && relayCookieDesc && relayCookieDesc.get && relayCookieDesc.set) {
        try {
          Object.defineProperty(Document.prototype, 'cookie', {
            get: function() { try { return relayCookieGet(); } catch (e) { return ''; } },
            set: function(v) { try { relayCookieSet(v); } catch (e) {} },
            configurable: true,
            enumerable: relayCookieDesc.enumerable
          });
        } catch (e) {}
      }

      // Mirrors decodeTrackingRedirect on the server side (same three
      // schemes). Needed here too because HTMLRewriter only ever sees the
      // initial server-rendered HTML — a search result link inserted into
      // the page by the site's OWN JavaScript (very likely, given how
      // JS-heavy modern search results rendering is) never passes through
      // server-side rewriting at all, only through this client-side path.
      // NOTE: every regex here is double-escaped (\\\\/ etc.) because this
      // whole script lives inside a template literal — one level of
      // backslashes is consumed when the template evaluates.
      function decodeTrackingRedirectClient(rawValue, baseUrl) {
        var u;
        try {
          u = new URL(rawValue, baseUrl);
        } catch (e) {
          return null;
        }
        if (/\\/ck\\/a$/i.test(u.pathname)) {
          var encoded = u.searchParams.get('u');
          if (encoded && encoded.slice(0, 2) === 'a1') {
            try {
              var b64 = encoded.slice(2).replace(/-/g, '+').replace(/_/g, '/');
              while (b64.length % 4 !== 0) b64 += '=';
              var decoded = atob(b64);
              if (/^https?:\\/\\//i.test(decoded)) return decoded;
            } catch (e) {}
          }
          return null;
        }
        if (/^\\/url$/i.test(u.pathname) && /(^|\\.)google\\.[a-z.]+$/i.test(u.hostname)) {
          var q = u.searchParams.get('q') || u.searchParams.get('url');
          if (q && /^https?:\\/\\//i.test(q)) return q;
          return null;
        }
        if (/(^|\\.)search\\.yahoo\\.com$/i.test(u.hostname)) {
          var ym = /\\/RU=([^\\/]+)/.exec(u.pathname);
          if (ym) {
            try {
              var yd = decodeURIComponent(ym[1]);
              if (/^https?:\\/\\//i.test(yd)) return yd;
            } catch (e) {}
          }
          return null;
        }
        if (/^\\/l\\/?$/i.test(u.pathname) && /(^|\\.)duckduckgo\\.com$/i.test(u.hostname)) {
          var uddg = u.searchParams.get('uddg');
          if (uddg && /^https?:\\/\\//i.test(uddg)) return uddg;
          return null;
        }
        return null;
      }

      // Repairs a "scheme:/host" prefix that some client code (Next.js's
      // router) produces by collapsing the double slash: https:/host -> https://host
      function fixSlashes(s) {
        return s.replace(/^(https?:)\\/(?!\\/)/i, '$1//');
      }

      // --- Captcha widgets ---------------------------------------------------
      // A captcha checks WHICH SITE is hosting it. Its widget URL carries that
      // site's name (hCaptcha: host= in the fragment or query; reCAPTCHA: co=,
      // the base64 of the origin), and the page's script fills it in from
      // location - which under the relay is the RELAY'S address. The provider
      // then rejects the sitekey ("invalid domain"). For URLs of the well-known
      // captcha providers, swap the relay's name for the embedding page's REAL
      // one. Whether a provider then accepts a solve is up to it (many also
      // judge the network the request comes from), but this removes the
      // mechanical reason they cannot.
      var RELAY_HOST = '';
      try { RELAY_HOST = new URL(proxyOrigin).host; } catch (e) {}
      function relayIsCaptchaUrl(u) {
        return /^https?:\\/\\/([^\\/?#]*\\.)?(hcaptcha\\.com|challenges\\.cloudflare\\.com|arkoselabs\\.com|funcaptcha\\.com|geetest\\.com|geevisit\\.com|friendlycaptcha\\.com|captcha-delivery\\.com|datadome\\.co|recaptcha\\.net|mtcaptcha\\.com|smartcaptcha\\.yandexcloud\\.net|captcha-api\\.yandex\\.ru|captcha\\.qq\\.com|qcloud\\.com|procaptcha\\.io|lemincaptcha\\.com|px-cloud\\.net|perimeterx\\.net|px-cdn\\.net)(\\/|\\?|#|$)/i.test(u) ||
          /^https?:\\/\\/(www\\.)?(google\\.com|gstatic\\.com)\\/recaptcha\\//i.test(u);
      }
      // Sign-in providers (OAuth / OpenID / social login) check the page's origin the
      // same way a captcha does: the widget or authorize URL carries it as origin=,
      // parent=, redirect_uri=... (often in the fragment, which never reaches the
      // Worker), and the page's script fills it in from location. Same repair.
      function relayIsAuthUrl(u) {
        return /^https?:\\/\\/([^\\/?#]*\\.)?(accounts\\.google\\.com|facebook\\.com|facebook\\.net|appleid\\.apple\\.com|login\\.microsoftonline\\.com|login\\.live\\.com|b2clogin\\.com|auth0\\.com|okta\\.com|oktapreview\\.com|onelogin\\.com|github\\.com|discord\\.com|slack\\.com|linkedin\\.com|twitter\\.com|x\\.com|id\\.twitch\\.tv|id\\.atlassian\\.com|auth\\.openai\\.com|accounts\\.spotify\\.com)(\\/|\\?|#|$)/i.test(u);
      }
      function relayFixCaptchaUrl(abs) {
        try {
          if (!RELAY_HOST || (abs.indexOf(RELAY_HOST) === -1 && abs.indexOf('co=') === -1) || !(relayIsCaptchaUrl(abs) || relayIsAuthUrl(abs))) return abs;
          var q = abs.search(/[?#]/);
          if (q < 0) return abs;
          var base = new URL(realBase());
          var tail = abs.slice(q).replace(/([?&#](?:host|hostname|domain|parent|origin|redirect_uri|redirect_url|app_origin|ancestor_origins)=)([^&#]*)/gi, function(m, pre, val) {
            var dv;
            try { dv = decodeURIComponent(val); } catch (e) { return m; }
            if (dv === proxyOrigin || dv.indexOf(proxyOrigin + '/') === 0) {
              // keep a path (redirect_uri=<relay>/callback); drop a relay wrapper
              var restPath = dv.slice(proxyOrigin.length);
              if (/^\\/https?:\\/\\//i.test(restPath)) return pre + encodeURIComponent(restPath.slice(1));
              return pre + encodeURIComponent(base.origin + restPath);
            }
            if (dv === RELAY_HOST) return pre + encodeURIComponent(base.host);
            return m;
          });
          tail = tail.replace(/([?&#]co=)([A-Za-z0-9_.%-]+)/, function(m, pre, val) {
            try {
              var b = decodeURIComponent(val).replace(/\\./g, '=').replace(/-/g, '+').replace(/_/g, '/');
              while (b.length % 4) b += '=';
              var plain = atob(b);
              var rel = new URL(proxyOrigin);
              var relPort = rel.port || (rel.protocol === 'https:' ? '443' : '80');
              if (plain !== rel.protocol + '//' + rel.hostname + ':' + relPort) return m;
              var rp = base.port || (base.protocol === 'https:' ? '443' : '80');
              var real = base.protocol + '//' + base.hostname + ':' + rp;
              return pre + btoa(real).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=/g, '.');
            } catch (e) { return m; }
          });
          return abs.slice(0, q) + tail;
        } catch (e) {
          return abs;
        }
      }

      // toProxied is called for every URL an app writes (images, scripts, XHRs): a
      // small memo keyed on the raw string, dropped whenever the document's base
      // changes, saves re-parsing the same strings.
      var relayProxMemo = new Map();
      var relayProxBase = '';
      function toProxied(raw) {
        if (typeof raw !== 'string' || !raw) return raw;
        var b = document.baseURI;
        if (b !== relayProxBase) { relayProxMemo.clear(); relayProxBase = b; }
        var hit = relayProxMemo.get(raw);
        if (hit !== undefined) return hit;
        var out = toProxiedUncached(raw);
        if (raw.length < 600) {
          if (relayProxMemo.size >= 2000) relayProxMemo.clear();
          relayProxMemo.set(raw, out);
        }
        return out;
      }
      function toProxiedUncached(raw) {
        try {
          if (typeof raw !== 'string' || !raw) return raw;
          if (/^(data|blob|javascript):/i.test(raw)) return raw;
          // A root-relative path that is ALREADY a proxy path: page JS read
          // location.pathname (which is "/https://real.site/page" under this
          // scheme) and fed it back into history/URL APIs. Never re-resolve
          // it against the real site, or the target gets embedded twice.
          // The second form is the same path after a framework collapsed "//".
          if (/^\\/https?:\\/\\//i.test(raw)) return proxyOrigin + raw;
          if (/^\\/https?:\\/(?!\\/)/i.test(raw)) return proxyOrigin + '/' + fixSlashes(raw.slice(1));
          // Already a fully-proxied absolute URL (server-rewritten) — but
          // that doesn't mean there's nothing left to fix. The wrapped
          // target itself could still be an undecoded tracking-redirect
          // URL, so check it the same way an unwrapped one would be.
          var proxiedPrefix = proxyOrigin + '/http';
          if (raw.indexOf(proxiedPrefix) === 0) {
            var wrapped = fixSlashes(raw.slice(proxyOrigin.length + 1));
            var decodedWrapped = decodeTrackingRedirectClient(wrapped, realBase());
            return proxyOrigin + '/' + (decodedWrapped || wrapped);
          }
          // Some components pre-resolve a root-relative src/url against
          // document.baseURI (our proxied <base>) before calling fetch —
          // that drops the real target, landing on the bare proxy origin
          // (e.g. GitHub's lazy-loaded sort/filter/"..." menus). Recover
          // the leftover path+query and re-resolve it against the real site
          // instead of wrapping the already-broken URL a second time.
          if (raw.indexOf(proxyOrigin) === 0) {
            var rest = raw.slice(proxyOrigin.length);
            var recovered = new URL(rest, realBase()).href;
            return proxyOrigin + '/' + recovered;
          }
          var decodedTarget = decodeTrackingRedirectClient(raw, realBase());
          var abs = new URL(decodedTarget || raw, realBase()).href;
          abs = relayFixCaptchaUrl(abs);
          return proxyOrigin + '/' + abs;
        } catch (e) {
          return raw;
        }
      }

      // --- Attribute / property interception ----------------------------
      // This is the piece that makes rewriting actually stick on JS-rendered
      // content, and it works on a different principle from the
      // MutationObserver further below.
      //
      // The observer is REACTIVE: React writes a raw href, the observer sees
      // it afterward and rewrites it. Two problems follow. There's a window
      // where the raw URL is genuinely live in the DOM (exactly what the
      // hover preview reads). And React keeps its own record of what it
      // wrote — on its next render it compares that against the DOM, sees
      // our value as a mismatch, and reverts it. We rewrite again. That loop
      // is not winnable by racing it faster.
      //
      // Hooking the setter/setAttribute instead is PREEMPTIVE: the value is
      // converted at the moment of assignment, so the raw URL never lands in
      // the DOM at all — no window to observe, nothing to revert.
      //
      // The getter is the other half, and it's what actually breaks the
      // revert loop: reads return the ORIGINAL unproxied URL. React reads
      // back exactly what it believes it wrote, sees no mismatch, and leaves
      // it alone. Site logic that compares or parses its own URLs also keeps
      // working, which a one-way rewrite would quietly break.
      var relayNativeGetAttr = Element.prototype.getAttribute;
      var relayNativeSetAttr = Element.prototype.setAttribute;

      // Inverse of toProxied: unwrap "<proxyOrigin>/<realUrl>" back to the
      // real URL. Used only by the getters below.
      function fromProxied(url) {
        if (typeof url !== 'string' || !url) return url;
        var prefix = proxyOrigin + '/';
        if (url.indexOf(prefix) === 0) {
          var rest = url.slice(prefix.length);
          if (/^https?:\\/\\//i.test(rest)) return rest;
        }
        return url;
      }

      var RELAY_URL_ATTR_NAMES = { href: 1, src: 1, action: 1, formaction: 1, data: 1, poster: 1 };

      try {
        Element.prototype.setAttribute = function(name, value) {
          try {
            if (RELAY_URL_ATTR_NAMES[name] && typeof value === 'string') {
              value = toProxied(value);
            }
          } catch (e) {}
          return relayNativeSetAttr.call(this, name, value);
        };
        Element.prototype.getAttribute = function(name) {
          var v = relayNativeGetAttr.call(this, name);
          try {
            if (RELAY_URL_ATTR_NAMES[name]) return fromProxied(v);
          } catch (e) {}
          return v;
        };
      } catch (e) {}

      function installOrbitBackBar() {
        if (window !== window.top) return;
        var host = document.createElement('div');
        host.style.cssText = 'all:initial!important;position:fixed!important;z-index:2147483646!important;' +
          'bottom:calc(10px + env(safe-area-inset-bottom,0px))!important;left:50%!important;transform:translateX(-50%)!important;';
        var root = host.attachShadow({ mode: 'closed' });
        var button = document.createElement('button');
        button.type = 'button';
        button.textContent = '←  Atrás';
        button.setAttribute('aria-label', 'Volver a la página anterior');
        button.style.cssText = 'font:500 14px system-ui,sans-serif;cursor:pointer;min-height:44px;padding:0 20px;' +
          'border-radius:24px;color:#fafafa;background:#202023;border:1px solid #67676b;box-shadow:0 2px 8px #0003;';
        button.hidden = true;
        button.addEventListener('click', function() { window.history.back(); });
        var bar = document.createElement('div');
        bar.style.cssText = 'display:flex;align-items:center;gap:4px;width:max-content;max-width:calc(100vw - 16px)';
        root.appendChild(bar);
        bar.appendChild(button);
        var home = document.createElement('button');
        home.type = 'button';
        home.style.cssText = button.style.cssText + 'padding:0;min-width:44px';
        home.setAttribute('aria-label', 'Ir al buscador inicial');
        home.innerHTML = '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="m3 11 9-8 9 8M5 10v11h5v-7h4v7h5V10"/></svg>';
        home.onclick = function() { location.assign(proxyOrigin + '/__relay_home'); };
        bar.appendChild(home);
        var search = document.createElement('form');
        search.style.cssText = 'min-width:0;margin:0';
        var input = document.createElement('input');
        input.type = 'search';
        input.placeholder = 'Buscar en orbit.';
        input.setAttribute('aria-label', 'Buscar en orbit.');
        input.setAttribute('enterkeyhint', 'search');
        input.style.cssText = 'box-sizing:border-box;width:min(34vw,220px);max-width:100%;height:44px;border-radius:22px;border:1px solid #67676b;background:#202023;color:#fafafa;padding:0 12px;font:16px system-ui';
        search.appendChild(input);
        bar.appendChild(search);
        ${addressBarDestination.toString()}
        search.addEventListener('submit', function(event) {
          event.preventDefault();
          event.stopPropagation();
          try { location.assign(addressBarDestination(input.value, proxyOrigin)); }
          catch (error) { input.setCustomValidity(error.message); input.reportValidity(); }
        });
        input.oninput = function() { input.setCustomValidity(''); };
        var marker = document.createElement('button');
        marker.type = 'button';
        marker.style.cssText = button.style.cssText + 'padding:0;width:44px;margin-left:4px;vertical-align:middle;';
        marker.innerHTML = '<svg aria-hidden="true" width="17" height="20" viewBox="0 0 20 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M4 3h12v18l-6-4-6 4z"/></svg>';
        bar.appendChild(marker);
        function updateBar(show) {
          if (!show && root.activeElement === input) return;
          bar.style.display = show ? 'flex' : 'none';
          button.hidden = !show || window.history.length < 2;
          marker.hidden = true;
          if (!show || !orbitStorage) return;
          try {
            var url = new URL(relayCurrentRealUrl());
            if (!['https:', 'http:'].includes(url.protocol) || url.origin === proxyOrigin) return;
            var saved = orbitStorage.getItem('${FAVORITE_PREFIX}' + url.href) !== null;
            marker.firstChild.setAttribute('fill', saved ? 'currentColor' : 'none');
            marker.setAttribute('aria-label', 'Favorito');
            marker.setAttribute('aria-pressed', String(saved));
            marker.title = saved ? 'Quitar de favoritos' : 'Guardar en favoritos';
            marker.hidden = false;
          } catch (e) {}
        }
        marker.addEventListener('click', function() {
          updateBar(true);
          if (marker.hidden) return;
          var url = new URL(relayCurrentRealUrl());
          var key = '${FAVORITE_PREFIX}' + url.href;
          try {
            if (orbitStorage.getItem(key) !== null) orbitStorage.removeItem(key);
            else orbitStorage.setItem(key, document.title.trim() || url.hostname);
            updateBar(true);
          } catch (e) { window.alert('No se pudo actualizar el favorito en este dispositivo.'); }
        });
        updateBar(document.documentElement.scrollHeight <= window.innerHeight);
        document.body.appendChild(host);
        window.addEventListener('storage', function() { if (!marker.hidden) updateBar(true); });
        window.addEventListener('pageshow', function() {
          updateBar(bar.style.display !== 'none' || document.documentElement.scrollHeight <= window.innerHeight);
        });

        var positions = new WeakMap();
        positions.set(document, Math.max(0, window.scrollY));
        document.addEventListener('scroll', function(event) {
          var target = event.target;
          var page = target === document || target === document.scrollingElement;
          var key = page ? document : target;
          var y = Math.max(0, page ? window.scrollY : target.scrollTop);
          if (!Number.isFinite(y)) return;
          var anchor = positions.get(key);
          if (anchor === undefined || y > anchor) {
            positions.set(key, y);
            updateBar(false);
          } else if (anchor - y >= 12) {
            positions.set(key, y);
            updateBar(true);
          }
        }, { capture: true, passive: true });
      }
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', installOrbitBackBar, { once: true });
      } else {
        installOrbitBackBar();
      }

      // Same treatment for the DOM *properties* (el.href = ...), which are a
      // separate code path from setAttribute — frameworks use one or the
      // other, so both need covering.
      try {
        var relayPropList = [
          [window.HTMLAnchorElement, 'href'], [window.HTMLAreaElement, 'href'],
          [window.HTMLScriptElement, 'src'], [window.HTMLImageElement, 'src'],
          [window.HTMLLinkElement, 'href'], [window.HTMLIFrameElement, 'src'],
          [window.HTMLVideoElement, 'src'], [window.HTMLAudioElement, 'src'],
          [window.HTMLSourceElement, 'src'], [window.HTMLObjectElement, 'data'],
          [window.HTMLFormElement, 'action']
        ];
        for (var relayPi = 0; relayPi < relayPropList.length; relayPi++) {
          (function(ctor, prop) {
            try {
              if (!ctor || !ctor.prototype) return;
              var d = Object.getOwnPropertyDescriptor(ctor.prototype, prop);
              if (!d || !d.get || !d.set) return;
              Object.defineProperty(ctor.prototype, prop, {
                get: function() { return fromProxied(d.get.call(this)); },
                set: function(v) { d.set.call(this, toProxied(String(v))); },
                configurable: true
              });
            } catch (e) {}
          })(relayPropList[relayPi][0], relayPropList[relayPi][1]);
        }
      } catch (e) {}

      // The real URL of the current page. In real-path mode the address bar
      // shows only a bare path, so the panel surfaces the full real URL and
      // can copy a working relay link for it.
      function relayCurrentRealUrl() {
        try {
          if (relaySpoofPath) return new URL(relaySpoofReal).origin + location.pathname + location.search + location.hash;
          return fromProxied(location.href);
        } catch (e) {
          return location.href;
        }
      }

      var __relayFailures = [];
      function recordOrbitVisit() {
        try {
          if (window !== window.top || !orbitStorage || orbitStorage.getItem('${HISTORY_ENABLED}') !== '1') return;
          var url = new URL(relayCurrentRealUrl());
          if (!['http:', 'https:'].includes(url.protocol) || url.origin === proxyOrigin) return;
          var key = '${VISIT_PREFIX}' + url.href;
          orbitStorage.setItem(key, JSON.stringify({ title: document.title.trim() || url.hostname, time: Date.now() }));
          var keys = Object.keys(orbitStorage).filter(function(k) { return k.startsWith('${VISIT_PREFIX}'); });
          if (keys.length > ${HISTORY_LIMIT}) {
            var dated = keys.map(function(k) {
              try { return [k, JSON.parse(orbitStorage.getItem(k)).time || 0]; } catch { return [k, 0]; }
            });
            dated.sort(function(a,b) { return b[1] - a[1]; }).slice(${HISTORY_LIMIT}).forEach(function(pair) {
              orbitStorage.removeItem(pair[0]);
            });
          }
        } catch (e) { /* Browsing continues if storage is unavailable. */ }
      }
      if (window === window.top) {
        window.addEventListener('pageshow', recordOrbitVisit);
        window.addEventListener('popstate', recordOrbitVisit);
        window.addEventListener('hashchange', recordOrbitVisit);
      }
      var MAX_LOGGED = 15;
      var __relayNoLinkSeen = {};
      // NO_LINK entries just record clicks on non-anchor elements (buttons,
      // divs, spans). They are not failures. Flip to true only when hunting
      // for link-less navigation that escapes the proxy.
      // Debug mode is switched on by visiting /__relay_debug on the relay (a
      // 24 h cookie), so it can be enabled from a phone without editing this
      // file. It turns on NO_LINK and NAV logging, adds Navigation-API events,
      // and keeps a log in sessionStorage that survives page jumps.
      var RELAY_DEBUG = /(?:^|;\\s*)__relay_debug=1/.test(relayRawCookie());
      var RELAY_LOG_NO_LINK = RELAY_DEBUG;
      var __relayHist = [];
      var refreshDebugPanel;
      if (RELAY_DEBUG) {
        try { __relayHist = JSON.parse(relayNativeSession.getItem('__relay_hist') || '[]'); } catch (e) { __relayHist = []; }
        if (!Array.isArray(__relayHist)) __relayHist = [];
        if (window === window.top) {
          if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', installDebugPanel, { once: true });
          else installDebugPanel();
        }
      }
      function installDebugPanel() {
        var host = document.createElement('div');
        host.style.cssText = 'all:initial!important;position:fixed!important;top:max(8px,env(safe-area-inset-top))!important;right:8px!important;z-index:2147483647!important;';
        var root = host.attachShadow({ mode: 'closed' });
        root.innerHTML = '<style>:host{color-scheme:dark}button,section{font:13px system-ui;color:#fafafa;background:#202023;border:1px solid #67676b;border-radius:12px}button{padding:8px 12px;cursor:pointer}#toggle{display:block;margin-left:auto}section{margin-top:5px;padding:12px;width:min(320px,80vw);max-height:60vh;overflow:auto}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 monospace}nav{display:flex;flex-wrap:wrap;gap:4px}</style>' +
          '<button id="toggle" type="button" aria-controls="panel" aria-expanded="false"></button><section id="panel" hidden><nav><button id="link">Copiar enlace</button><button id="copy">Copiar registro</button><button id="mode">Ajustes del sitio</button><button id="ip">IP</button><button id="frames">Marcos</button></nav><p role="status"></p><pre></pre></section>';
        var toggle = root.getElementById('toggle');
        var panel = root.getElementById('panel');
        var status = root.querySelector('[role=status]');
        var log = root.querySelector('pre');
        refreshDebugPanel = function() {
          toggle.textContent = 'orbit. · ' + __relayHist.length;
          if (!panel.hidden) log.textContent = __relayHist.map(function(r) {
            return [r.t, r.method, r.status, r.url, r.note, r.page].filter(Boolean).join(' ');
          }).join('\\n') || 'Todavía no hay eventos.';
        };
        toggle.onclick = function() {
          panel.hidden = !panel.hidden;
          toggle.setAttribute('aria-expanded', String(!panel.hidden));
          refreshDebugPanel();
        };
        async function copy(text) {
          try { await navigator.clipboard.writeText(text); status.textContent = 'Copiado.'; }
          catch { status.textContent = 'No se pudo copiar.'; }
        }
        root.getElementById('link').onclick = function() { copy(proxyOrigin + '/' + relayCurrentRealUrl()); };
        root.getElementById('copy').onclick = function() { copy(log.textContent); };
        root.getElementById('mode').onclick = function() { location.href = proxyOrigin + '/settings?site=' + encodeURIComponent(new URL(relayCurrentRealUrl()).hostname); };
        root.getElementById('frames').onclick = function() {
          status.textContent = Array.from(document.querySelectorAll('iframe,frame'), function(f) { return f.getAttribute('src') || '(sin URL)'; }).join(' · ') || 'Sin marcos.';
        };
        root.getElementById('ip').onclick = async function() {
          try {
            var response = await origFetch.call(window, proxyOrigin + '${IP_PATH}');
            var info = await response.json();
            status.textContent = 'IP de salida: ' + (info.relay && info.relay.ip || 'no disponible');
          } catch { status.textContent = 'IP no disponible.'; }
        };
        refreshDebugPanel();
        document.body.appendChild(host);
      }
      function relayHistPush(entry) {
        try {
          __relayHist.unshift(entry);
          if (__relayHist.length > 60) __relayHist.length = 60;
          if (refreshDebugPanel) refreshDebugPanel();
          relayNativeSession.setItem('__relay_hist', JSON.stringify(__relayHist));
        } catch (e) {}
      }
      // Logs every history.pushState/replaceState call (original -> proxied).
      // Turn on to see exactly which URL page JS handed the router.
      var RELAY_LOG_NAV = RELAY_DEBUG;

      // Ad and analytics URLs. In a game context their failures are expected (an
      // ad blocker in the browser, a network that refuses them, an SDK probing
      // for blockers) and would bury the failures that matter, so they are left
      // out of the panel unless debug mode is on, and they are never retried.
      var RELAY_AD_HOST = /^https?:\\/\\/([^\\/?#]*\\.)?(googlesyndication\\.com|doubleclick\\.net|googleadservices\\.com|googletagservices\\.com|googletagmanager\\.com|google-analytics\\.com|imasdk\\.googleapis\\.com|2mdn\\.net|adnxs\\.com|appnexus\\.com|amazon-adsystem\\.com|rubiconproject\\.com|pubmatic\\.com|openx\\.net|casalemedia\\.com|indexww\\.com|smartadserver\\.com|adsafeprotected\\.com|moatads\\.com|doubleverify\\.com|iasds01\\.com|scorecardresearch\\.com|hotjar\\.com|connect\\.facebook\\.net|media\\.net|a-mo\\.net|richaudience\\.com|unrulymedia\\.com|3lift\\.com|triplelift\\.com|ay\\.delivery|sonobi\\.com|33across\\.com|yellowblue\\.io|connectad\\.io|nexx360\\.io|ingage\\.tech|4dex\\.io|marphezis\\.com|presage\\.io|intentiq\\.com|fuseplatform\\.net|adform\\.net|improvedigital\\.com|onetag-sys\\.com|teads\\.tv|sharethrough\\.com|gumgum\\.com|yieldmo\\.com|taboola\\.com|outbrain\\.com|bidswitch\\.net|adsrvr\\.org|liveintent\\.com|id5-sync\\.com|bluekai\\.com|krxd\\.net|permutive\\.com|lijit\\.com|sovrn\\.com|adkernel\\.com|mgid\\.com|adsco\\.re|bat\\.bing\\.com|t\\.poki\\.io|an\\.yandex\\.ru|adfox\\.yandex\\.ru|adfox\\.ru|yandexadexchange\\.net|yabs\\.yandex\\.ru|adfstat\\.yandex\\.ru|criteo\\.(com|net)|mc\\.yandex\\.(ru|com))(\\/|\\?|#|:|$)/i;
      var RELAY_AD_PATH = /\\/(ads|prebid)[\\/._-]/i;
      function relayIsAdUrl(u) {
        try { return RELAY_AD_HOST.test(u) || RELAY_AD_PATH.test(u); } catch (e) { return false; }
      }

      function relayLogFailure(method, realUrl, status, note) {
        try {
          // Cloudflare edge instrumentation on the target (RUM beacons like
          // POST /cdn-cgi/rum) 404s through the relay by design — it is
          // never a site defect, only log noise.
          if (typeof realUrl === 'string' && realUrl.indexOf('/cdn-cgi/') !== -1) return;
          if (relayGame && !RELAY_DEBUG && typeof realUrl === 'string' && relayIsAdUrl(realUrl)) return;
          if (!note && typeof realUrl === 'string' && relayIsCaptchaUrl(realUrl)) note = 'captcha provider: may not complete through orbit.';
          __relayFailures.unshift({ method: method, url: realUrl, status: status, note: note || '' });
          if (__relayFailures.length > MAX_LOGGED) __relayFailures.pop();
          if (RELAY_DEBUG) {
            relayHistPush({ t: new Date().toTimeString().slice(0, 8), page: relayCurrentRealUrl(),
              method: method, url: realUrl, status: status, note: note || '' });
          }
        } catch (e) {}
      }

      // Resource load failures (a broken image, a CSS/JS file 404ing, a
      // script 404ing) don't fire on fetch/XHR/WebSocket at all, and these
      // error events don't bubble — a capture-phase listener on window is
      // the only way to observe them globally. Preload/prefetch/modulepreload
      // hint failures are EXCLUDED: they're non-breaking by design, and
      // they fire transient errors in the race between insertion and href
      // rewriting (DDG's wpm.* webpack preloads did exactly this — the page
      // itself kept working). Real <script>/<img> failures still log.
      window.addEventListener('error', function(e) {
        var el = e.target;
        if (!el || !el.tagName) return;
        var tag = el.tagName.toUpperCase();
        if (['IMG', 'SCRIPT', 'LINK', 'AUDIO', 'VIDEO', 'SOURCE', 'IFRAME'].indexOf(tag) === -1) return;
        if (tag === 'LINK') {
          var rel = (el.rel || '').toLowerCase();
          if (/preload|prefetch|prerender|preconnect|dns-prefetch|modulepreload/.test(rel)) return;
        }
        var src = el.src || el.href || '?';
        relayLogFailure(tag, src, 'LOAD_ERR', 'failed to load');
      }, true);
      // ---------------------------------------------------------------

      // Debug mode: record EVERY navigation, including location.href = ...
      // assignments that no script can intercept, via the Navigation API
      // (Chromium; absent in some Safari versions), and note page unloads in
      // the persisted log so a jump back to a home page can be traced.
      if (RELAY_LOG_NAV) {
        try {
          if (window.navigation && typeof window.navigation.addEventListener === 'function') {
            window.navigation.addEventListener('navigate', function(e) {
              try {
                relayLogFailure('NAVIGATE', e.destination.url, e.navigationType,
                  (e.formData ? 'form submit, ' : '') + (e.sameDocument ? 'same-document' : 'new document'));
              } catch (x) {}
            });
          }
          window.addEventListener('pagehide', function() {
            try {
              relayHistPush({ t: new Date().toTimeString().slice(0, 8), page: relayCurrentRealUrl(),
                method: 'PAGEHIDE', url: '-', status: 'UNLOAD', note: 'document unloading' });
            } catch (x) {}
          });
        } catch (e) {}
      }

      // Rebuilds a Request object against the proxied URL. The body is
      // BUFFERED rather than re-streamed: a streamed upload needs HTTP/2
      // plus duplex:'half' and fails outright on any redirect, which showed
      // up as "Failed to fetch" on POSTs built with new Request(url, {body}).
      // Falls back to the original Request if anything here throws.
      function relayRebuildRequest(req, init) {
        var newUrl = toProxied(req.url);
        // init (when the page passed fetch(request, init)) merges over the
        // Request's own entries, like the spec — merging here keeps a later
        // fetch(rebuiltRequest, init) call from throwing on the duplicate
        // body/method (a body can only be claimed by one of them).
        var hasInit = !!init && typeof init === 'object';
        var opts = {
          method: (hasInit && init.method) || req.method,
          headers: (hasInit && init.headers) || req.headers,
          credentials: (hasInit && init.credentials) || req.credentials,
          redirect: (hasInit && init.redirect) || req.redirect,
          signal: (hasInit && init.signal) || req.signal
        };
        var initBody = hasInit && init.body !== undefined && init.body !== null ? init.body : null;
        if (initBody && ['GET', 'HEAD'].indexOf(opts.method) === -1) {
          if (typeof initBody.getReader === 'function') opts.duplex = 'half';
          opts.body = initBody;
          try { return Promise.resolve(new Request(newUrl, opts)); }
          catch (e) { return Promise.resolve(req); }
        }
        var hasBody = req.body !== null && ['GET', 'HEAD'].indexOf(opts.method) === -1;
        if (!hasBody) {
          try { return Promise.resolve(new Request(newUrl, opts)); }
          catch (e) { return Promise.resolve(req); }
        }
        var cloned;
        try { cloned = req.clone(); } catch (e) { return Promise.resolve(req); }
        return cloned.arrayBuffer().then(function(buf) {
          opts.body = buf;
          return new Request(newUrl, opts);
        }).catch(function() { return req; });
      }

      // Patched fetch: pages commonly call fetch()/XHR with relative or
      // root-relative URLs. Route them through the proxy — same-origin from
      // the browser's perspective, so no CORS issue (the Worker does the
      // real cross-origin fetch server-side). Handles string URLs, URL
      // objects, and Request objects.
      try {
        var origFetch = window.fetch;
        // Game context only: a GET that fails with a network error or a transient
        // 5xx / Cloudflare edge status is tried again (up to two more times, after
        // 0.4 s and 1.2 s). A game that cannot load one asset usually stops.
        var RELAY_RETRY_STATUS = { 502: 1, 503: 1, 504: 1, 520: 1, 521: 1, 522: 1, 523: 1, 524: 1 };
        var relayFetchRetry = function(self, p, init, method) {
          var attempt = 0;
          var m = String(method || 'GET').toUpperCase();
          var sig = (init && init.signal) || (p && typeof p === 'object' && p.signal) || null;
          var ustr = '';
          try { ustr = fromProxied(typeof p === 'string' ? p : ((p && p.url) || '')); } catch (e) {}
          var can = function() {
            if (!relayGame || attempt >= 2) return false;
            if (relayIsAdUrl(ustr)) return false;
            if (m !== 'GET' && m !== 'HEAD') return false;
            if (sig && sig.aborted) return false;
            return true;
          };
          var wait = function() {
            attempt++;
            return new Promise(function(r) { setTimeout(r, attempt === 1 ? 400 : 1200); });
          };
          var go = function() {
            return origFetch.call(self, p, init).then(function(res) {
              if (RELAY_RETRY_STATUS[res.status] && can()) return wait().then(go);
              return res;
            }, function(err) {
              if (can() && !(err && err.name === 'AbortError')) return wait().then(go);
              throw err;
            });
          };
          return go();
        };
        window.fetch = function(input, init) {
          var self = this;
          var method = (init && init.method) || (input && input.method) || 'GET';
          var originalForLog = typeof input === 'string' ? input :
            (input && (input.url || input.href)) || '';
          var prepared;
          try {
            if (typeof input === 'string') {
              prepared = Promise.resolve(toProxied(input));
            } else if (input && typeof input.url === 'string') {
              prepared = relayRebuildRequest(input, init);
            } else if (input && typeof input.href === 'string') {
              prepared = Promise.resolve(toProxied(input.href));
            } else {
              prepared = Promise.resolve(input);
            }
          } catch (e) {
            prepared = Promise.resolve(input);
          }
          return prepared.then(function(p) {
            // When a Request was rebuilt, its merged method/headers/body live
            // on p itself — re-passing init's copies would throw. Any other
            // init keys (mode, cache, integrity, referrer, ...) still apply.
            if (init && typeof init === 'object' && input && typeof input.url === 'string' &&
                p && typeof p === 'object' && p !== input) {
              var relayRestInit = init;
              try {
                relayRestInit = Object.assign({}, init);
                delete relayRestInit.method;
                delete relayRestInit.headers;
                delete relayRestInit.body;
                delete relayRestInit.signal;
                delete relayRestInit.credentials;
                delete relayRestInit.redirect;
              } catch (e) { relayRestInit = null; }
              if (relayRestInit) return relayFetchRetry(self, p, relayRestInit, method);
            }
            return relayFetchRetry(self, p, init, method);
          }).then(function(res) {
            if (!res.ok) {
              if (RELAY_DEBUG) {
                // Debug mode: include the start of the response body. Anti-bot
                // endpoints explain themselves there (a 418 with a challenge
                // type, a rate-limit code, ...).
                try {
                  res.clone().text().then(function(t) {
                    relayLogFailure(method, originalForLog, res.status, t.slice(0, 200));
                  }, function() { relayLogFailure(method, originalForLog, res.status); });
                } catch (e) { relayLogFailure(method, originalForLog, res.status); }
              } else {
                relayLogFailure(method, originalForLog, res.status);
              }
            }
            return res;
          }, function(err) {
            relayLogFailure(method, originalForLog, 'ERR', err && err.message);
            throw err;
          });
        };
      } catch (e) {}

      try {
        var origOpen = XMLHttpRequest.prototype.open;
        XMLHttpRequest.prototype.open = function(method, url) {
          this.__relayMethod = method;
          this.__relayUrl = url;
          try {
            if (url !== undefined && url !== null) arguments[1] = toProxied(String(url));
          } catch (e) {}
          return origOpen.apply(this, arguments);
        };

        var origSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.send = function() {
          var xhr = this;
          xhr.addEventListener('loadend', function() {
            if (xhr.status === 0 || xhr.status >= 400) {
              var xhrNote = '';
              if (RELAY_DEBUG) {
                try {
                  if (!xhr.responseType || xhr.responseType === 'text') xhrNote = String(xhr.responseText || '').slice(0, 200);
                } catch (e) {}
              }
              relayLogFailure(xhr.__relayMethod || '?', xhr.__relayUrl || '?', xhr.status || 'ERR', xhrNote);
            }
          });
          return origSend.apply(this, arguments);
        };
      } catch (e) {}

      // Search results (Bing, Google, etc.) very commonly open a result via
      // a JS window.open(url, '_blank') call rather than a plain link — a
      // separate API from fetch/XHR/click, previously unpatched entirely.
      // Rewrite the URL before it reaches the real window.open, same as
      // every other patched API above.
      try {
        if (typeof window.open === 'function') {
          var origWindowOpen = window.open;
          window.open = function(url, target, features) {
            var proxied;
            try {
              proxied = (url && !/^about:/i.test(url)) ? toProxied(String(url)) : url;
            } catch (e) {
              proxied = url;
            }
            return origWindowOpen.call(window, proxied, target, features);
          };
        }
      } catch (e) {}

      // EventSource (Server-Sent Events) is a distinct API from fetch/XHR —
      // many streaming chat/AI apps use it to deliver responses token by
      // token. Unpatched, a relative or cross-origin EventSource URL either
      // resolves against the wrong origin or hits a real CORS wall, and the
      // stream never opens — which can look like "nothing happens" on the
      // page (a message that never sends or never gets a reply).
      try {
        if (typeof window.EventSource === 'function') {
          var OrigEventSource = window.EventSource;
          var PatchedEventSource = function(url, opts) {
            return new OrigEventSource(toProxied(String(url)), opts);
          };
          PatchedEventSource.prototype = OrigEventSource.prototype;
          PatchedEventSource.CONNECTING = OrigEventSource.CONNECTING;
          PatchedEventSource.OPEN = OrigEventSource.OPEN;
          PatchedEventSource.CLOSED = OrigEventSource.CLOSED;
          window.EventSource = PatchedEventSource;
        }
      } catch (e) {}

      // WebSocket is a separate global, untouched by the fetch/XHR patches
      // above. Unpatched, a page connecting to wss://real-site.com/socket
      // would either bypass the proxy entirely, or get rejected by the
      // target's own Origin check (the handshake's Origin header reflects
      // THIS page's origin — our proxy's — not the real site's). Route it
      // through the same path-embedded scheme instead.
      try {
        if (typeof window.WebSocket === 'function') {
          var OrigWebSocket = window.WebSocket;
          var proxyWsOrigin = proxyOrigin.replace(/^http/, 'ws');

          // Reuses toProxied()'s relative-URL resolution AND its
          // self-referential-origin recovery, by converting ws(s) <-> http(s)
          // around it, rather than duplicating that logic separately. Without
          // the recovery step, a page building its WS url from its own
          // location.origin — which, under this proxy, IS our own origin, a
          // common "connect to same-host websocket" pattern — produces a
          // self-referential URL the server has to refuse outright, which is
          // exactly what caused an endless connect/retry loop.
          var toProxiedWs = function(raw) {
            var httpForm = String(raw).replace(/^ws/, 'http');
            var proxiedHttp = toProxied(httpForm);
            var prefix = proxyOrigin + '/';
            if (proxiedHttp.indexOf(prefix) === 0) {
              return proxyWsOrigin + '/' + proxiedHttp.slice(prefix.length).replace(/^http/, 'ws');
            }
            return proxiedHttp.replace(/^http/, 'ws');
          };

          var PatchedWebSocket = function(url, protocols) {
            var proxied, realTarget;
            try {
              proxied = toProxiedWs(url);
              var wsPrefix = proxyWsOrigin + '/';
              realTarget = proxied.indexOf(wsPrefix) === 0 ? proxied.slice(wsPrefix.length) : proxied;
            } catch (e) {
              proxied = url;
              realTarget = url;
            }
            // Tell the Worker which real page opens the socket (a handshake has no
            // Referer); it becomes the Origin of the upstream handshake.
            try {
              var wsPageOrigin = new URL(realBase()).origin;
              proxied = proxied + (proxied.indexOf('?') === -1 ? '?' : '&') + '__relay_po=' + encodeURIComponent(wsPageOrigin);
            } catch (e) {}
            var sock = protocols !== undefined
              ? new OrigWebSocket(proxied, protocols)
              : new OrigWebSocket(proxied);
            sock.addEventListener('error', function() {
              relayLogFailure('WS', realTarget, 'ERR', 'connection failed');
            });
            sock.addEventListener('close', function(e) {
              // 1000/1005 are normal closure codes — anything else is worth
              // surfacing (e.g. the Worker rejected the upgrade, or the real
              // target refused the handshake).
              if (e.code !== 1000 && e.code !== 1005) {
                relayLogFailure('WS', realTarget, e.code, e.reason || 'closed unexpectedly');
              }
            });
            // Debug mode: how long the socket lived and how much it carried, which is
            // what separates "never connected" from "dropped after a minute".
            if (RELAY_DEBUG) {
              var wsT0 = Date.now();
              var wsCount = 0;
              sock.addEventListener('open', function() { relayLogFailure('WS', realTarget, 'OPEN', 'connected'); });
              sock.addEventListener('message', function() { wsCount++; });
              sock.addEventListener('close', function(e) {
                relayLogFailure('WS', realTarget, 'CLOSE ' + e.code, Math.round((Date.now() - wsT0) / 1000) + ' s, ' + wsCount + ' messages' + (e.reason ? ', ' + e.reason : ''));
              });
            }
            return sock;
          };
          PatchedWebSocket.prototype = OrigWebSocket.prototype;
          PatchedWebSocket.CONNECTING = OrigWebSocket.CONNECTING;
          PatchedWebSocket.OPEN = OrigWebSocket.OPEN;
          PatchedWebSocket.CLOSING = OrigWebSocket.CLOSING;
          PatchedWebSocket.CLOSED = OrigWebSocket.CLOSED;
          window.WebSocket = PatchedWebSocket;
        }
      } catch (e) {}

      // WebRTC leaks the visitor's real address (host and server-reflexive ICE
      // candidates), which no header handling can hide. With protection on, every
      // RTCPeerConnection is created with iceTransportPolicy 'relay': only
      // candidates through a TURN server are used, so a connection either goes via
      // a relay server or does not form.
      try {
        if (relayRtc) {
          ['RTCPeerConnection', 'webkitRTCPeerConnection'].forEach(function(name) {
            var OrigRtc = window[name];
            if (typeof OrigRtc !== 'function') return;
            var PatchedRtc = function(cfg, constraints) {
              var c = {};
              try { c = Object.assign({}, cfg || {}); } catch (e) {}
              c.iceTransportPolicy = 'relay';
              return constraints !== undefined ? new OrigRtc(c, constraints) : new OrigRtc(c);
            };
            PatchedRtc.prototype = OrigRtc.prototype;
            if (OrigRtc.generateCertificate) PatchedRtc.generateCertificate = OrigRtc.generateCertificate;
            window[name] = PatchedRtc;
          });
        }
      } catch (e) {}

      // Web Workers: games and big apps (Emscripten/Unity/Godot threads, audio
      // and physics engines) start workers with a URL the page wrote for the
      // REAL site. An absolute URL would bypass the relay and be refused as
      // cross-origin; a root-relative one escapes to the relay's origin. Route
      // the URL through the same resolution as everything else. blob:/data:
      // URLs pass through toProxied untouched.
      try {
        if (typeof window.Worker === 'function') {
          var OrigWorker = window.Worker;
          var PatchedWorker = function(url, opts) {
            var wu = url;
            try {
              if (typeof url === 'string' || (url && typeof url.href === 'string')) wu = toProxied(String(url));
            } catch (e) {}
            return opts !== undefined ? new OrigWorker(wu, opts) : new OrigWorker(wu);
          };
          PatchedWorker.prototype = OrigWorker.prototype;
          window.Worker = PatchedWorker;
        }
      } catch (e) {}
      try {
        if (typeof window.SharedWorker === 'function') {
          var OrigSharedWorker = window.SharedWorker;
          var PatchedSharedWorker = function(url, opts) {
            var su = url;
            try {
              if (typeof url === 'string' || (url && typeof url.href === 'string')) su = toProxied(String(url));
            } catch (e) {}
            return opts !== undefined ? new OrigSharedWorker(su, opts) : new OrigSharedWorker(su);
          };
          PatchedSharedWorker.prototype = OrigSharedWorker.prototype;
          window.SharedWorker = PatchedSharedWorker;
        }
      } catch (e) {}

      // navigator.sendBeacon is another network API the fetch/XHR patches never
      // see: left alone, every analytics/ad beacon goes straight from the
      // visitor's browser to a third party, around the relay (showing the real
      // IP and, for game SDKs, never reaching the relay's ad-host filter).
      try {
        if (navigator && typeof navigator.sendBeacon === 'function') {
          var origBeacon = navigator.sendBeacon;
          navigator.sendBeacon = function(url, data) {
            var bu = url;
            try { bu = toProxied(String(url)); } catch (e) {}
            return origBeacon.call(navigator, bu, data);
          };
        }
      } catch (e) {}

      // document.referrer inside a proxied page is "<relay>/https://real.site/..."
      // (or the relay's own address), which breaks the site/portal checks that
      // game SDKs and embeds run on it. Show the real referring URL instead.
      try {
        var relayRefDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'referrer');
        if (relayRefDesc && relayRefDesc.get) {
          Object.defineProperty(Document.prototype, 'referrer', {
            get: function() {
              var rr = relayRefDesc.get.call(this);
              try {
                var ur = fromProxied(rr);
                if (ur !== rr) return ur;
                // A frame on the relay's second hostname is referred by a page on
                // the main one: "<other relay host>/https://real.site/...".
                var mm = /^https?:\\/\\/([^\\/]+)\\/(https?:\\/\\/.+)$/i.exec(rr);
                if (mm && mm[1].split('.').slice(-2).join('.') === location.hostname.split('.').slice(-2).join('.')) return mm[2];
                return rr;
              } catch (e) { return rr; }
            },
            configurable: true,
            enumerable: relayRefDesc.enumerable
          });
        }
      } catch (e) {}

      // Under this proxy, two frames that the page author believes are on
      // different real origins (a game's outer chrome and its embedded
      // iframe, for instance) are BOTH actually served from this proxy's
      // own origin. postMessage's targetOrigin argument exists specifically
      // to restrict delivery to a matching origin — used correctly (an
      // explicit real origin, not '*'), it would silently fail here, since
      // the actual origin never matches what the page author wrote. This
      // was flagged previously as a likely contributor to cross-frame
      // game/widget communication breaking under the proxy.
      //
      // Rewriting to '*' trades away that origin check for correctness of
      // delivery — reasonable for a personal browsing proxy, but worth
      // being explicit about: this is not preserving the security boundary
      // the original page author intended.
      // Wrapped in try/catch deliberately: reassigning a native prototype
      // method can throw in some browser contexts, and an unguarded throw
      // here would silently halt the REST of this script's top-level
      // execution — including everything registered after it (pushState
      // patching, the click/submit interceptors). A postMessage patch
      // failing should cost only postMessage rewriting, not every
      // safety-critical patch that comes after it in the file.
      // postMessage's targetOrigin check can never pass under this proxy: the
      // page author writes the REAL origin, but every frame is served from OUR
      // origin. For the Window interface, postMessage is an OWN property of
      // each window object, not of Window.prototype, so the earlier prototype
      // patch never took effect. Patch the instance instead, and patch
      // same-origin iframe windows (including about:blank ones the page
      // creates itself, which never run this script) the first time the page
      // touches them via iframe.contentWindow.
      // Rewriting targetOrigin to '*' trades away the origin check the page
      // author intended, for correctness of delivery.
      function relayPatchPostMessage(w) {
        try {
          if (!w || w.__relayPM) return;
          var orig = w.postMessage;
          if (typeof orig !== 'function') return;
          var wrapped = function(message, targetOrigin) {
            var args = Array.prototype.slice.call(arguments);
            try {
              var t = args[1];
              if (typeof t === 'string' && t !== '*') {
                args[1] = '*';
              } else if (t && typeof t === 'object' && typeof t.targetOrigin === 'string' && t.targetOrigin !== '*') {
                args[1] = Object.assign({}, t, { targetOrigin: '*' });
              }
            } catch (e) {}
            return orig.apply(w, args);
          };
          Object.defineProperty(w, '__relayPM', { value: true });
          w.postMessage = wrapped;
        } catch (e) {}
      }
      relayPatchPostMessage(window);

      try {
        var relayCwDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
        if (relayCwDesc && relayCwDesc.get) {
          Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
            get: function() {
              var w = relayCwDesc.get.call(this);
              relayPatchPostMessage(w);
              return w;
            },
            configurable: true
          });
        }
      } catch (e) {}

      // Every page and frame the relay serves lives on the relay's origin, so
      // event.origin on a message between them is always the relay's - and the
      // origin checks that widgets, captchas, payment and sign-in frames run on
      // incoming messages ("is this really https://hcaptcha.com?") all fail. A
      // message from a frame of a different REAL site now reports that site's
      // real origin; from a frame of the page's own real site it keeps the relay
      // origin (what the page's own location.origin says). Names the page
      // derived from the relay's host (see DERIVED_HOST_ALIASES) are mapped back
      // to the derived form the page expects.
      function relayVirtualOrigin(realOrigin) {
        try {
          var u = new URL(realOrigin);
          var host = u.hostname.toLowerCase();
          var page = new URL(realBase()).hostname.toLowerCase();
          var rh = location.hostname.toLowerCase();
          var pd = page.indexOf('.'), rd = rh.indexOf('.');
          if (pd < 1 || rd < 1 || host === page) return realOrigin;
          var pLabel = page.slice(0, pd), pRest = page.slice(pd + 1), rLabel = rh.slice(0, rd), rRest = rh.slice(rd + 1);
          var port = u.port ? ':' + u.port : '';
          if (host.slice(-(page.length + 1)) === '.' + page) return u.protocol + '//' + host.slice(0, host.length - page.length) + rh + port;
          var hd = host.indexOf('.');
          if (hd > pLabel.length && host.slice(hd + 1) === pRest && host.slice(0, hd).indexOf(pLabel + '-') === 0) {
            return u.protocol + '//' + rLabel + host.slice(0, hd).slice(pLabel.length) + '.' + rRest + port;
          }
        } catch (e) {}
        return realOrigin;
      }
      try {
        var relayMeDesc = Object.getOwnPropertyDescriptor(MessageEvent.prototype, 'origin');
        if (relayMeDesc && relayMeDesc.get) {
          Object.defineProperty(MessageEvent.prototype, 'origin', {
            get: function() {
              var o = relayMeDesc.get.call(this);
              try {
                if (o !== proxyOrigin) {
                  // A message from a page or frame on the relay's OTHER hostname (see
                  // Game frames in Settings): the sender's real origin comes from the
                  // iframe that holds it, or from our own referrer when the sender is
                  // the page that embeds us.
                  try {
                    var s0 = this.source;
                    if (s0 && s0 !== window) {
                      var frs0 = document.querySelectorAll('iframe');
                      for (var f0 = 0; f0 < frs0.length; f0++) {
                        if (frs0[f0].contentWindow === s0) {
                          var m0 = /^https?:\\/\\/[^\\/]+\\/(https?:\\/\\/[^\\/]+)/i.exec(relayNativeGetAttr.call(frs0[f0], 'src') || '');
                          if (m0) return new URL(m0[1]).origin;
                        }
                      }
                    }
                    if (relayRefDesc && relayRefDesc.get) {
                      var r0 = relayRefDesc.get.call(document) || '';
                      var m1 = /^https?:\\/\\/[^\\/]+\\/(https?:\\/\\/[^\\/]+)/i.exec(r0);
                      if (m1 && r0.indexOf(o + '/') === 0) return new URL(m1[1]).origin;
                    }
                  } catch (e0) {}
                  return o;
                }
                var src = this.source;
                if (!src || src === window) return o;
                var b = src.document && src.document.baseURI;
                var pfx = proxyOrigin + '/';
                if (!b || b.indexOf(pfx) !== 0) return o;
                var rest = b.slice(pfx.length);
                if (!/^https?:\\/\\//i.test(rest)) return o;
                var realOrigin = new URL(rest).origin;
                if (realOrigin === new URL(realBase()).origin) return o;
                return relayVirtualOrigin(realOrigin);
              } catch (e) {
                return o;
              }
            },
            configurable: true,
            enumerable: relayMeDesc.enumerable
          });
        }
      } catch (e) {}

      // SPA client-side routing (history.pushState/replaceState) changes the
      // address bar directly, with no network request at all — none of the
      // fetch/XHR/WebSocket interceptors above can see this. A page's own
      // pushState('/results?q=hi') resolves against the CURRENT address
      // (our proxy), landing on the bare proxy origin with no embedded
      // target at all — this is what produced a URL like
      // "proxy.../results?search_query=hi" with youtube.com missing.
      function relayUpdateBaseTag(proxiedUrl) {
        try {
          var prefix = proxyOrigin + '/';
          if (proxiedUrl.indexOf(prefix + 'http') !== 0) return;
          var baseEl = document.querySelector('base');
          if (baseEl) baseEl.setAttribute('href', proxiedUrl);
        } catch (e) {}
      }

      // Wrapped for the same reason as the postMessage patch above: a throw
      // here must not be able to silently disable everything registered
      // after it, especially the click/submit interceptors.
      // In real-path mode the address bar must keep showing real paths, so the
      // proxied URL is used only for <base>; the history entry gets the real
      // path. Cross-origin or unparseable URLs fall back to the proxied form.
      function relayAddressUrl(proxiedUrl) {
        if (!relaySpoofPath) return proxiedUrl;
        try {
          var ru = new URL(fromProxied(proxiedUrl));
          if (ru.origin === new URL(relaySpoofReal).origin) return ru.pathname + ru.search + ru.hash;
        } catch (e) {}
        return proxiedUrl;
      }

      try {
        var origPushState = history.pushState;
        var origReplaceState = history.replaceState;

        history.pushState = function(state, title, url) {
          if (url !== undefined && url !== null) {
            var relayOrigPush = String(url);
            url = toProxied(relayOrigPush);
            if (RELAY_LOG_NAV) relayLogFailure('PUSH', relayOrigPush, 'NAV', '-> ' + url);
            var relayAddrPush = relayAddressUrl(url);
            relayUpdateBaseTag(url);
            url = relayAddrPush;
          }
          var result = origPushState.call(this, state, title, url);
          if (url != null) recordOrbitVisit();
          return result;
        };

        history.replaceState = function(state, title, url) {
          if (url !== undefined && url !== null) {
            var relayOrigReplace = String(url);
            url = toProxied(relayOrigReplace);
            if (RELAY_LOG_NAV) relayLogFailure('REPLACE', relayOrigReplace, 'NAV', '-> ' + url);
            var relayAddrReplace = relayAddressUrl(url);
            relayUpdateBaseTag(url);
            url = relayAddrReplace;
          }
          var result = origReplaceState.call(this, state, title, url);
          if (url != null) recordOrbitVisit();
          return result;
        };
      } catch (e) {}

      // Navigation guard. Page code that sets location.href / location.assign /
      // location.replace to an ADDRESS ON THE REAL SITE ("go to the canonical
      // domain", "this game must run on crazygames.com", an SDK sending the top
      // window home) leaves the relay, and a page script cannot intercept an
      // assignment to location. The Navigation API (Chromium) can: it fires a
      // cancelable "navigate" event for every navigation of this window, also
      // when another frame (a game's iframe) starts it. A navigation to a
      // different http(s) origin is cancelled and redone through the relay. Two
      // things stop it from fighting a page: a redirect to the very page already
      // open is only cancelled (a redirect loop of a site that dislikes the relay's
      // hostname would otherwise reload forever), and more than four guarded
      // navigations in ten seconds (counted per tab) are cancelled without being
      // redone. Browsers without the API keep the old behaviour. Form posts are
      // left alone (the server rewrites their action).
      try {
        if (window.navigation && typeof window.navigation.addEventListener === 'function') {
          var relayGuardCount = function() {
            var now = Date.now();
            var list = [];
            try { list = JSON.parse(relayNativeSession.getItem('__relay_ng') || '[]'); } catch (x) { list = []; }
            list = list.filter(function(t) { return now - t < 10000; });
            list.push(now);
            try { relayNativeSession.setItem('__relay_ng', JSON.stringify(list)); } catch (x) {}
            return list.length;
          };
          window.navigation.addEventListener('navigate', function(e) {
            try {
              if (!e.cancelable || e.hashChange || e.formData) return;
              if (typeof e.downloadRequest === 'string') return;
              var dest = new URL(e.destination.url);
              if (!/^https?:$/.test(dest.protocol) || dest.origin === location.origin) return;
              // The relay's own other hostname (game frames live on their own
              // origin, see Game frames in Settings) is not an escape.
              if (dest.hostname.split('.').slice(-2).join('.') === location.hostname.split('.').slice(-2).join('.')) return;
              e.preventDefault();
              var samePage = false;
              try { samePage = new URL(relayCurrentRealUrl()).href.split('#')[0] === dest.href.split('#')[0]; } catch (x) {}
              if (samePage || relayGuardCount() > 4) {
                if (RELAY_DEBUG) relayLogFailure('NAVGUARD', dest.href, 'CANCELLED', samePage ? 'redirect to this same page' : 'navigation loop');
                return;
              }
              var target = toProxied(dest.href);
              if (!target || target === dest.href) return;
              if (RELAY_DEBUG) relayLogFailure('NAVGUARD', dest.href, 'REDIRECT', '-> ' + target);
              setTimeout(function() { window.location.href = target; }, 0);
            } catch (x) {}
          });
        }
      } catch (e) {}

      // Back/forward navigation between pushState entries restores the URL
      // without a network request either — keep <base> in sync there too.
      window.addEventListener('popstate', function() {
        if (relaySpoofPath) {
          try {
            relayUpdateBaseTag(proxyOrigin + '/' + new URL(relaySpoofReal).origin +
              location.pathname + location.search);
          } catch (e) {}
          return;
        }
        relayUpdateBaseTag(location.href);
      });

      // Dynamically-created content (React, Vue, or any JS setting
      // href/src directly from already-fetched data) never passes through
      // server-side HTMLRewriter (which only sees the initial HTML) NOR
      // any of the fetch/XHR/WebSocket patches above (no new request
      // happens at render time — the data was already fetched earlier).
      // This is what left DuckDuckGo's actual result links — rendered by
      // React from a separately-fetched payload — completely unrewritten,
      // and it's a general pattern on any JS-heavy site, not DDG-specific.
      // Watching the DOM directly, rather than any particular request or
      // event, is the only way to catch this regardless of framework.
      var RELAY_URL_ATTRS = {
        A: 'href', IMG: 'src', SCRIPT: 'src', LINK: 'href', IFRAME: 'src',
        VIDEO: 'src', AUDIO: 'src', SOURCE: 'src', EMBED: 'src', OBJECT: 'data',
        FORM: 'action'
      };
      var RELAY_URL_SELECTOR =
        'a[href],img[src],script[src],link[href],iframe[src],' +
        'video[src],audio[src],source[src],embed[src],object[data],form[action]';

      function relayRewriteElement(el) {
        try {
          var attr = RELAY_URL_ATTRS[el.tagName];
          if (!attr) return;
          // Native accessors deliberately: the hooked getAttribute returns
          // the UNWRAPPED original, so the already-proxied check below would
          // never match and this would re-rewrite the same element forever,
          // each write retriggering the observer that called us.
          // GET forms are handled by the submit interceptor; only forms that
          // POST (a login, above all) need their action pointed through the relay.
          if (el.tagName === 'FORM' && (relayNativeGetAttr.call(el, 'method') || 'get').toLowerCase() === 'get') return;
          var raw = relayNativeGetAttr.call(el, attr);
          if (!raw || raw.charAt(0) === '#' || /^(javascript|data|blob|mailto|tel):/i.test(raw)) return;
          // Already correctly proxied — no-op. Also what stops this from
          // re-triggering itself forever: writing the rewritten value
          // below is itself an attribute mutation the observer sees, and
          // on that second pass this check is what makes it a no-op.
          if (raw.indexOf(proxyOrigin + '/http') === 0) return;
          var proxied = toProxied(raw);
          if (proxied && proxied !== raw) relayNativeSetAttr.call(el, attr, proxied);
        } catch (e) {}
      }

      function relayScanForUrlElements(node) {
        if (!node || node.nodeType !== 1) return;
        if (RELAY_URL_ATTRS[node.tagName]) relayRewriteElement(node);
        if (node.querySelectorAll) {
          var els = node.querySelectorAll(RELAY_URL_SELECTOR);
          for (var i = 0; i < els.length; i++) relayRewriteElement(els[i]);
        }
      }

      relayScanForUrlElements(document.documentElement);

      // Diagnostic sweep: find any <a href> that's still a raw absolute
      // external URL, not proxied at all — this is the concrete check for
      // whether relayScanForUrlElements/the MutationObserver above are
      // actually catching everything, rather than relying on manual
      // inspection. Runs a few times at increasing delays to also catch
      // content that renders later (lazy-loaded results, infinite scroll).
      function relayScanForStaleLinks() {
        try {
          var anchors = document.querySelectorAll('a[href]');
          var found = [];
          for (var i = 0; i < anchors.length && found.length < 5; i++) {
            // Native accessor, same reason as relayRewriteElement: the hooked
            // getAttribute unwraps proxified URLs back to the real target,
            // which made every correctly-rewritten link read as "stale".
            var href = relayNativeGetAttr.call(anchors[i], 'href');
            if (!/^https?:\\/\\//i.test(href)) continue; // only absolute http(s) hrefs are unambiguous
            if (href.indexOf(proxyOrigin) === 0) continue; // already correctly proxied
            found.push(href);
          }
          for (var j = 0; j < found.length; j++) {
            relayLogFailure('LINK', found[j], 'UNREWRITTEN', 'raw absolute href still in DOM');
          }
        } catch (e) {}
      }
      // Diagnostic only: run it when the browser is idle, never in the middle
      // of the page's own work.
      function relaySweepWhenIdle() {
        if (typeof window.requestIdleCallback === 'function') window.requestIdleCallback(relayScanForStaleLinks, { timeout: 3000 });
        else relayScanForStaleLinks();
      }
      // Diagnostics only — the sweep logs UNREWRITTEN links to the panel and
      // can create the panel button on findings, so it must not run (nor
      // cost main-thread time on every page load) for ordinary browsing.
      if (RELAY_DEBUG) {
        setTimeout(relaySweepWhenIdle, 1500);
        setTimeout(relaySweepWhenIdle, 4000);
        setTimeout(relaySweepWhenIdle, 8000);
      }

      var relayObserver = null;
      if (typeof MutationObserver === 'function' && !relayLean) {
        relayObserver = new MutationObserver(function(mutations) {
          var added = [];
          for (var i = 0; i < mutations.length; i++) {
            var addedNodes = mutations[i].addedNodes;
            for (var j = 0; j < addedNodes.length; j++) {
              if (addedNodes[j].nodeType === 1) added.push(addedNodes[j]);
            }
          }
          if (!added.length) return;
          // A node whose ancestor was added in the same batch is covered by
          // scanning that ancestor's subtree; scanning it again would make a
          // large page's parse quadratic.
          var batch = new Set(added);
          for (var k = 0; k < added.length; k++) {
            var covered = false;
            for (var anc = added[k].parentNode; anc; anc = anc.parentNode) {
              if (batch.has(anc)) { covered = true; break; }
            }
            if (!covered) relayScanForUrlElements(added[k]);
          }
        });
        relayObserver.observe(document.documentElement, { childList: true, subtree: true });
      }
      // A game page the list did not know: a canvas and almost no links means the
      // DOM watcher has nothing to repair and only costs frame time.
      if (relayGame && !relayLean) {
        window.addEventListener('load', function() {
          try {
            if (relayObserver && document.querySelector('canvas') && document.querySelectorAll('a[href]').length < 5) {
              relayObserver.disconnect();
            }
          } catch (e) {}
        });
      }

      // Link click interception. Capture phase: must run BEFORE the page's
      // own click-tracking-then-navigate handlers, not after. Search
      // engines commonly intercept result clicks (preventDefault, log a
      // beacon) then navigate via their own location.href assignment
      // shortly after — bubble phase + checking e.defaultPrevented (an
      // earlier approach) saw defaultPrevented=true from that same
      // preventDefault call and backed off, letting their un-proxied
      // navigation through untouched. That's what let every search
      // engine's result clicks escape the proxy.
      //
      // Skip elements that are semantically UI controls (menu/dropdown
      // triggers, tabs) rather than real navigation, using ARIA attributes
      // rather than timing — this preserves GitHub-style menus wrapped in
      // <a> that the page handles itself. role="button" and aria-expanded
      // are deliberately NOT used as skip signals: both are commonly
      // applied to genuine navigating links too, and treating either as a
      // skip let those escape uncontrolled.
      //
      // 'click' and 'auxclick' share this handler — auxclick is what fires
      // for middle-click/open-in-new-tab, a DIFFERENT event from 'click',
      // so that path otherwise used the raw, un-rewritten href with no
      // interception at all.
      function relayHandleLinkClick(e) {
        if (e.defaultPrevented) return;
        // e.target is retargeted to the shadow host for clicks originating
        // inside a Shadow DOM boundary (Web Components), so .closest('a')
        // on it can miss the actual link entirely, letting the click fall
        // through to native, unintercepted navigation. composedPath()
        // includes the true originating chain regardless of shadow
        // boundaries; falls back to [e.target] where unsupported.
        var path = typeof e.composedPath === 'function' ? e.composedPath() : [e.target];
        var link = null;
        for (var i = 0; i < path.length; i++) {
          if (path[i] && path[i].tagName === 'A') { link = path[i]; break; }
        }
        if (!link) {
          // Diagnostic: no <a> anywhere in the click's path at all. If a
          // site's "links" are actually non-anchor clickable elements (a
          // <div> or <span> with its own onClick, common in React UIs),
          // this interceptor can never see them regardless of any
          // href-handling logic — logging what WAS clicked is the only way
          // to confirm that rather than keep guessing blindly.
          // Ordinary form controls (buttons, inputs, textareas, selects)
          // are EXPECTED clickables, not fake links — logging every tap
          // flooded the panel. Skipped. Remaining entries dedupe per
          // element so repeated taps (menus, carousels, scroll regions)
          // log once, not every press.
          if (!RELAY_LOG_NO_LINK) return;
          try {
            var clickedEl = path[0];
            if (clickedEl && clickedEl.nodeType === 1) {
              if (['BUTTON', 'TEXTAREA', 'INPUT', 'SELECT', 'OPTION', 'LABEL', 'SUMMARY'].indexOf(clickedEl.tagName) !== -1) return;
              var cls = clickedEl.className;
              var desc = clickedEl.tagName +
                (clickedEl.id ? '#' + clickedEl.id : '') +
                (typeof cls === 'string' && cls ? '.' + cls.trim().split(/\\s+/).join('.') : '');
              if (__relayNoLinkSeen[desc]) return;
              __relayNoLinkSeen[desc] = 1;
              relayLogFailure(e.type.toUpperCase(), desc, 'NO_LINK', 'no <a> found in click path');
            }
          } catch (err) {}
          return;
        }
        // aria-haspopup is a strong, unambiguous signal that this isn't
        // real navigation — it specifically means "opens a menu/dialog".
        var haspopup = link.getAttribute('aria-haspopup');
        var isUiControl = haspopup && haspopup.toLowerCase() !== 'false';
        if (isUiControl) return;
        // Native accessor: the hooked getAttribute returns the unwrapped
        // original, which would defeat the already-proxied check below and
        // make this hijack every click instead of letting correct links
        // navigate natively.
        var raw = relayNativeGetAttr.call(link, 'href');
        if (!raw || raw.charAt(0) === '#' || /^(javascript|mailto|tel):/i.test(raw)) return;
        // Already correctly proxied (the common case — any link server-side
        // rewriting already handled) — do nothing and let native browser
        // behavior take it from here. Intercepting anyway needlessly blocks
        // any other legitimate click handler the site had on this link (via
        // stopImmediatePropagation below), and forcing target="_blank"
        // through window.open() instead of native anchor behavior is
        // exactly the kind of pattern some browsers' popup blockers flag.
        if (raw.indexOf(proxyOrigin + '/http') === 0) return;
        e.preventDefault();
        // Without this, the page's own handler still runs afterward
        // (preventDefault doesn't stop propagation) and its un-proxied
        // location.href assignment would overwrite ours a moment later —
        // same tick, last assignment wins.
        e.stopImmediatePropagation();
        var proxied = toProxied(raw);
        // auxclick (middle-click) always means a new tab, regardless of the
        // link's own target attribute — that's the whole point of the
        // gesture. Plain click respects target="_blank" the same as before.
        if (e.type === 'auxclick' || (link.target && link.target !== '_self')) {
          window.open(proxied, e.type === 'auxclick' ? '_blank' : link.target);
        } else {
          window.location.href = proxied;
        }
      }
      document.addEventListener('click', relayHandleLinkClick, true);
      document.addEventListener('auxclick', relayHandleLinkClick, true);

      // Shared by both the 'submit' event listener below (catches
      // requestSubmit() and genuine user-triggered submissions) and the
      // HTMLFormElement.prototype.submit() patch further down (catches
      // direct .submit() calls, which — per spec — never fire a 'submit'
      // event at all, so the listener alone can't see them).
      function relaySubmitGetForm(form) {
        var target = form.getAttribute('data-proxy-target') || form.action;
        if (!target) return false;
        var method = (form.getAttribute('method') || 'get').toLowerCase();
        if (method !== 'get') return false; // POST left to default handling
        // toProxied/fromProxied round-trip: a JS-created form whose action
        // resolved against our proxied <base> (e.g. "<proxy>/search") is
        // recovered against the REAL site instead of the relay's own origin.
        var urlObj = new URL(fromProxied(toProxied(target)), realBase());
        var params = new URLSearchParams();
        new FormData(form).forEach(function(value, key) {
          if (typeof value === 'string') params.append(key, value);
        });
        urlObj.search = params.toString();
        var relayFormDest = proxyOrigin + '/' + urlObj.href;
        // Respect the form's own target: _blank (and named windows) open a
        // new tab, everything else navigates this one, as the site intended.
        var relayFormTgt = (form.getAttribute('target') || '').toLowerCase();
        if (relayFormTgt && relayFormTgt !== '_self' && relayFormTgt !== '_parent' && relayFormTgt !== '_top') {
          window.open(relayFormDest, relayFormTgt);
        } else {
          window.location.href = relayFormDest;
        }
        return true;
      }

      document.addEventListener('submit', function(e) {
        var form = e.target;
        if (!form || form.tagName !== 'FORM') return;
        if (relaySubmitGetForm(form)) e.preventDefault();
      }, true);

      // form.submit() bypasses the 'submit' event entirely (a documented
      // DOM quirk) — a <textarea>-based search box (which doesn't submit
      // on Enter natively, unlike a single-line <input>) commonly has its
      // own JS call this directly to make Enter work, which is invisible
      // to the listener above no matter what it does.
      try {
        var origFormSubmit = HTMLFormElement.prototype.submit;
        HTMLFormElement.prototype.submit = function() {
          try {
            if (relaySubmitGetForm(this)) return;
          } catch (e) {}
          return origFormSubmit.call(this);
        };
      } catch (e) {}
    })();
  `;
}


async function relaySearch(url, env, ctx) {

    const q = (url.searchParams.get('q') || '').trim();
    const page = Math.max(1,
      parseInt(url.searchParams.get('page'), 10) || 1
    );

    if (!q) {
        return Response.redirect(url.origin, 302);
    }

    if (!env.SERPAPI_API_KEY) {
        return new Response('Falta SERPAPI_API_KEY', {
            status: 500
        });
    }

    const params = new URLSearchParams({
        engine: 'google',
        q: q,
        hl: 'es',
        gl: 'es',
        safe: 'off',
        api_key: env.SERPAPI_API_KEY,
        start: String((page - 1) * 10)
    });

    let data;

    try {
        const response = await fetch(
            'https://serpapi.com/search.json?' + params
        );

        data = await response.json();

        if (!response.ok) {
          throw new Error(
          data.error || 'HTTP ' + response.status
        );
      }

        if (data.error) {
          if (data.error.includes("hasn't returned any results")) {
            data.organic_results = [];
          } else {
            throw new Error(data.error);
          }
        }

    } catch (error) {
    return new Response(
        'Error de búsqueda: ' + error.message,
        { status: 502 }
    );
}

    const results = (data.organic_results || []).map(item => {

        let target;

        try {
            target = new URL(item.link);

            if (!['http:', 'https:'].includes(target.protocol)) {
                return '';
            }
        } catch {
            return '';
        }

        let icon = new URL('/favicon.ico', target);
        if (item.favicon) {
            try {
                const supplied = new URL(item.favicon, target);
                if (['https:', 'http:'].includes(supplied.protocol)) icon = supplied;
            } catch { /* Use the site's default icon. */ }
        }

        return `
            <article>
                <small>${escapeHtml(target.hostname)}</small>

                <a href="/${escapeHtml(target.href)}">
                    <span class="result-icon" aria-hidden="true">
                        ${escapeHtml(target.hostname.replace(/^www\./i, '').charAt(0).toUpperCase())}
                        <img src="/${escapeHtml(icon.href)}" alt="" width="16" height="16" loading="lazy"
                             decoding="async" onload="this.style.visibility='visible'">
                    </span>
                    <span>${escapeHtml(item.title || 'Sin título')}</span>
                </a>

                <p>${escapeHtml(item.snippet || '')}</p>
            </article>
        `;

    }).join('');

    return new Response(`
       
<!DOCTYPE html>
<html lang="es" data-theme="light">
<head>
<link rel="icon" type="image/png" sizes="64x64" href="/__orbit_icon.png?v=curva2"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
    <meta charset="UTF-8">
    <meta name="viewport"
          content="width=device-width, initial-scale=1">

    <title>Búsqueda · orbit.</title>
    <script>try { if (localStorage.getItem('relay-theme') === 'dark') document.documentElement.dataset.theme = 'dark'; } catch {}</script>

    <style>

        :root {
            color-scheme: dark;
            --bg: #0e0e10;
            --surface: #18181c;
            --hover: #222228;
            --border: #2b2b32;
            --text: #e8e8ed;
            --muted: #92929e;
            --accent: #6C89FF;
        }

        [data-theme="light"] {
            color-scheme: light;
            --bg: #ffffff;
            --surface: #f5f5f7;
            --hover: #ececf0;
            --border: #dedee4;
            --text: #202124;
            --muted: #70757a;
            --accent: #2547F4;
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            background: var(--bg);
            color: var(--text);
            font-family: system-ui, -apple-system,
                         BlinkMacSystemFont, sans-serif;
            transition: background .2s, color .2s;
        }

        header {
            position: sticky;
            top: 0;
            z-index: 100;
            background: var(--bg);
            border-bottom: 1px solid var(--border);
        }

        .header-inner {
            max-width: 1150px;
            margin: auto;
            padding: 12px 24px;
            display: flex;
            align-items: center;
            gap: 16px;
        }

        form {
            flex: 1;
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 2px 3px 2px 18px;
            min-width: 0;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 30px;
            transition: border-color .2s;
        }

        form:focus-within {
            border-color: var(--muted);
        }

        input {
            flex: 1;
            min-width: 0;
            padding: 12px 0;
            border: none;
            outline: none;
            background: transparent;
            color: var(--text);
            font-size: 16px;
        }

        button {
            cursor: pointer;
            font-family: inherit;
        }

        .search-button, .theme-button {
            display: grid;
            place-items: center;
            flex: 0 0 44px;
            width: 44px;
            height: 44px;
            border: 0;
            border-radius: 50%;
            background: transparent;
            color: var(--text);
        }

        .header-inner button:hover { background: var(--hover); }
        .header-inner button:focus-visible { outline: 2px solid currentColor; outline-offset: -3px; }
        .theme-button .sun, [data-theme="dark"] .theme-button .moon { display: none; }
        [data-theme="dark"] .theme-button .sun { display: block; }

        main {
            max-width: 850px;
            margin: auto;
            padding: 28px 24px;
        }

        .metadata {
            color: var(--muted);
            font-size: 13px;
            margin-bottom: 18px;
        }

        article {
            padding: 22px 18px;
            border-bottom: 1px solid var(--border);
            border-radius: 12px;
            transition: background .15s;
        }

        article:hover {
            background: var(--surface);
        }

        article small {
            display: block;
            color: var(--muted);
            font-size: 13px;
            overflow-wrap: anywhere;
        }

        article a {
            display: flex;
            align-items: baseline;
            gap: 8px;
            overflow-wrap: anywhere;
            color: var(--accent);
            font-size: 21px;
            font-weight: 500;
            line-height: 1.4;
            margin-top: 7px;
            text-decoration: none;
        }

        article a:hover {
            text-decoration: underline;
        }

        .result-icon {
            position: relative;
            flex: 0 0 16px;
            height: 16px;
            border-radius: 3px;
            background: var(--surface);
            color: var(--muted);
            text-align: center;
            font: 600 11px/16px system-ui, sans-serif;
        }
        .result-icon img {
            position: absolute;
            inset: 0;
            object-fit: contain;
            background: var(--surface);
            visibility: hidden;
        }

        article p {
            color: var(--text);
            opacity: .8;
            font-size: 14px;
            line-height: 1.7;
            margin: 8px 0 0;
        }

        .pagination {
            display: flex;
            justify-content: center;
            align-items: center;
            gap: 16px;
            margin: 40px 0;
        }

        .pagination a {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 24px;
            padding: 12px 22px;
            color: var(--text);
            text-decoration: none;
            transition: background .15s;
        }

        .pagination a:hover {
            background: var(--hover);
        }

        .pagination span {
            color: var(--muted);
            font-size: 14px;
        }

        footer {
            text-align: center;
            color: var(--muted);
            font-size: 12px;
            padding: 25px;
            border-top: 1px solid var(--border);
        }

        @media (max-width: 600px) {

            .header-inner {
                display: grid;
                grid-template-columns: 1fr 44px;
                gap: 4px 8px;
                padding: 6px 12px 10px;
            }

            .header-inner .orbit-brand { grid-area: 1 / 1 / 2 / 3; justify-self: center; }
            .theme-button { grid-area: 1 / 2; justify-self: end; }
            #searchForm { grid-column: 1 / -1; }
            main {
                padding: 20px 10px;
            }

            .metadata {
                padding: 0 12px;
            }

            article {
                padding: 18px 12px;
            }

            article a {
                font-size: 19px;
            }

            .pagination {
                gap: 10px;
            }

            .pagination a {
                padding: 10px 15px;
            }
        }

        @media (prefers-reduced-motion: reduce) {
            * {
                transition: none;
            }
        }

    ${ORBIT_BRAND_CSS}
</style>
</head>

<body>

    <header>
        <div class="header-inner">

            <a class="orbit-brand" href="/">${ORBIT_WORDMARK}</a>

            <form id="searchForm" action="/__relay_search" method="GET">

                <input
                    name="q"
                    value="${escapeHtml(q)}"
                    placeholder="Buscar en orbit."
                    aria-label="Buscar en orbit."
                    autocomplete="off"
                    required
                >

                <button class="search-button"
                        type="submit"
                        aria-label="Buscar">

                    <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                         stroke-width="1.6" stroke-linecap="round" aria-hidden="true">
                        <circle cx="10.5" cy="10.5" r="6.5"/>
                        <path d="m15.3 15.3 5 5"/>
                    </svg>

                </button>

            </form>

            <button class="theme-button"
                    id="themeButton"
                    aria-label="Cambiar tema"
                    title="Cambiar tema">

                <svg class="moon" width="19" height="19" viewBox="0 0 24 24" fill="none"
                     stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" aria-hidden="true">
                    <path d="M20.5 14A8.7 8.7 0 0 1 10 3.5 8.7 8.7 0 1 0 20.5 14Z"/>
                </svg>
                <svg class="sun" width="19" height="19" viewBox="0 0 24 24" fill="none"
                     stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true">
                    <circle cx="12" cy="12" r="4"/>
                    <path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/>
                </svg>

            </button>

        </div>
    </header>

    <main>

        <div class="metadata">
            Resultados de búsqueda · Página ${page}
        </div>

        <section>
            ${results || '<p>No se encontraron resultados.</p>'}
        </section>

        <nav class="pagination">

            ${page > 1 ? `
                <a href="/__relay_search?q=${encodeURIComponent(q)}&page=${page - 1}">
                    ← Anterior
                </a>
            ` : ''}

            <span>Página ${page}</span>

            ${data.serpapi_pagination?.next ? `
                <a href="/__relay_search?q=${encodeURIComponent(q)}&page=${page + 1}">
                    Siguiente →
                </a>
            ` : ''}

        </nav>

    </main>

    <footer>
        orbit.
    </footer>

    <script>

        ${addressBarDestination.toString()}

        const searchForm = document.getElementById('searchForm');
        const searchInput = searchForm.elements.q;
        searchForm.addEventListener('submit', function(event) {
            event.preventDefault();
            try {
                window.location.href = addressBarDestination(searchInput.value, location.origin);
            } catch (error) {
                searchInput.setCustomValidity(error.message);
                searchInput.reportValidity();
            }
        });
        searchInput.addEventListener('input', function() {
            searchInput.setCustomValidity('');
        });

        const themeButton =
            document.getElementById('themeButton');

        function setTheme(theme) {

            document.documentElement.setAttribute(
                'data-theme', theme
            );

            const label = theme === 'dark' ? 'Activar modo claro' : 'Activar modo oscuro';
            themeButton.setAttribute('aria-label', label);
            themeButton.title = label;
        }

        setTheme(document.documentElement.dataset.theme);

        themeButton.addEventListener('click', function() {

            const current =
                document.documentElement.getAttribute('data-theme');

            const next = current === 'dark' ? 'light' : 'dark';
            setTheme(next);
            try { localStorage.setItem('relay-theme', next); } catch {}

        });

    </script>

</body>
</html>
    `, {
        headers: {
            'Content-Type': 'text/html; charset=UTF-8',
            'Cache-Control': 'no-store',
            'Referrer-Policy': 'no-referrer'
        }
    });
}
