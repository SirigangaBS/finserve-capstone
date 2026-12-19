# Wireless Hardening (Phase 4)
| Item | Before | After |
|---|---|---|
| Corporate SSID | WPA2-PSK shared passphrase | WPA3-Enterprise, 802.1X + RADIUS (EAP-TLS) |
| Guest SSID | Flat network, no isolation | Separate VLAN (e.g. 30), client isolation ON, internet-only ACL |
| Management | Default admin creds | Unique creds, MFA on controller, mgmt VLAN only |
| Rogue AP detection | None | WIPS enabled, alerts to SIEM |
Test: attempt offline dictionary attack on captured WPA2 handshake (own lab AP) -> infeasible with 802.1X.
