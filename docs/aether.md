# Auto Route & Route Checks

### Auto route and route checks

The protocol editor offers **Auto** for the main route only. It tries saved
configs (including subscription entries), then built-in routes, in sequence,
with the configured additional exits. Each attempt must answer an HTTP 204
check through the final local SOCKS endpoint. On desktop, the successful
session itself is retained; Auto does not continue checking other candidates.
A failed attempt is stopped and drained before the next one. Cancel prevents
subsequent attempts, although cleanup of the current engine may take time.
Auto in desktop TUN mode requires starting the application with the necessary
administrator privileges.

Individual **Test** and **Test All** checks use temporary proxy-mode sessions
and require the app's engines to be idle. They save the latest result alongside
saved-config results. Native Xray, sing-box and Mihomo documents are currently
not supported by these isolated checks because they may open their own services;
share links are supported. Auto on desktop starts the configured real session
and can try native documents, subject to the core's capabilities.

On Android and iOS, the VPN service/extension owns the real TUN session. Auto
currently probes an isolated proxy and then asks that platform service to start
the winner; it cannot transfer the exact tested session across that boundary.
Some platform-specific engines, especially external Psiphon, may not support
an isolated probe. These paths need real-device verification.
