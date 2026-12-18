# Examples

Each example is a self-contained Rust binary built on the library's built-in HTTP/1.1 server with no extra dependencies beyond `aws-lc-rs`, `serde`, and `serde_json`. Every scenario exercises both valid protocol exchanges and negative security assertions.

| Example | Scenario & Protocols Covered | Command |
| --- | --- | --- |
| [`quickstart.rs`](quickstart.rs) | Minimal authorization server host with login and consent routes | `cargo run --example quickstart` |
| [`quickstart_axum.rs`](quickstart_axum.rs) | Optional Axum router integration (`axum` feature) | `cargo run --example quickstart_axum --features axum` |
| [`service_to_service.rs`](service_to_service.rs) | Discovery, Client Credentials (Basic & form body), co-hosted scope enforcement, standalone JWKS validation, `private_key_jwt` (RFC 7523) | `cargo run --example service_to_service` |
| [`web_sso_and_logout.rs`](web_sso_and_logout.rs) | Authorization Code + PKCE (`S256`), remembered consent, UserInfo, one-time refresh token rotation & replay rejection, Hybrid SSO (`c_hash`), Back-Channel Logout JWTs, End Session | `cargo run --example web_sso_and_logout` |
| [`browser_spa_pkce.rs`](browser_spa_pkce.rs) | Public SPA serving WebCrypto SHA-256 PKCE HTML/JS, positive & negative CORS validation across auth and API servers (`-- --serve` for live browser UI) | `cargo run --example browser_spa_pkce` |
| [`file_backed_stores.rs`](file_backed_stores.rs) | Disk-backed `ClientStore`, `ResourceStore`, `PersistedGrantStore`, and `UserStore` surviving server restarts with SCIM 2.0 provisioning & deactivation checks | `cargo run --example file_backed_stores` |
| [`signing_key_rotation.rs`](signing_key_rotation.rs) | Persistent EC PKCS#8 `SigningKeyStore` across restarts, multi-key JWKS grace-window rotation, rogue-key rejection, `AutomaticKeyManager` | `cargo run --example signing_key_rotation` |
| [`cli_and_device_flows.rs`](cli_and_device_flows.rs) | Public/confidential ROPC, opaque Reference Tokens with RFC 7662 introspection & RFC 7009 revocation, parameterized scopes (`transfer:42`), custom `ExtensionGrantValidator`, RFC 8628 Device Flow, loopback PKCE | `cargo run --example cli_and_device_flows` |
| [`fapi_dpop_and_enterprise.rs`](fapi_dpop_and_enterprise.rs) | FAPI 2.0, PAR (RFC 9126), DPoP sender-constrained tokens & nonce challenges (RFC 9449), Resource Indicators (RFC 8707), RFC 9207 `iss`, JAR/JARM, CIBA, SAML 2.0 SSO bridge, multi-tenant Spaces | `cargo run --example fapi_dpop_and_enterprise` |
