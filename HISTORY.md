# History

## v1.0.0 (2026-12-22)

Initial stable release of `github.com/v-e-r-n/quikstop` — a lightweight, zero-framework Go backend toolkit under the Apache-2.0 license.

### Packages Included

- **Root (`quikstop`)**: Environment helpers (`GetEnv`, `ReqEnv`, `ResolveAddr`), graceful HTTP server lifecycle (`ListenAndServeGracefully`), and unified single-import re-exports ([aliases.go](aliases.go)).
- **`cache`**: Pluggable `Cache` and generic `TypedCache[T]` with deep-copying LRU `MemoryCache` and Redis/Valkey `RedisCache` (`redis://`, `rediss://`, `valkey://`, `valkeys://`).
- **`core`**: Shared structured `log/slog` logger accessor across all subpackages.
- **`cors`**: Configurable CORS middleware with `Vary: Origin` handling and strict preflight `OPTIONS` interception (`204`/`403`).
- **`db`**: Dialect-aware SQLite3/PostgreSQL connection pooling (`Connect`, `ConnectContext`), `?`→`$N` PostgreSQL query rebinding (`Rebind`), SQLite WAL/FK/busy-timeout tuning, and embedded Goose migrations (`Migrate`, `MigrateContext`) with PostgreSQL advisory locking.
- **`events`**: Real-time Server-Sent Events (SSE) pub/sub (`EventBus`), bounded worker-pool `Dispatcher` with per-event timeouts, O(1) `StreamManager` with per-client and global connection caps, and `NewSSEHandler` with per-write deadlines and safe multi-line framing.
- **`haiku`**: Human-readable non-cryptographic slug generator (`frosty-otter-2a3f`).
- **`httputil`**: Standardized JSON response (`JSON`, `Error`) and bounded, single-value request body decoding (`DecodeJSON`).
- **`jwt`**: HS256-only JWT access/refresh token generation, verification (minimum 32-byte secret), and strict `Bearer` authentication middleware with opt-in `?token=` and scope extraction.
- **`limiter`**: Bounded O(1) LRU token-bucket IP rate limiter middleware with trusted-proxy `X-Forwarded-For` parsing, opt-in proxy headers, and HTTPS-only remote CIDR list loading (`FetchTrustedProxies`, `WithTrustedProxiesFrom`).
- **`mcfeely`**: Transactional email delivery interface with Console and TLS-enforced SMTP adapters (RFC 5322 envelope validation, mandatory STARTTLS/TLS on non-loopback relays, fail-closed `AUTH`, CRLF normalization).
- **`otp`**: Passwordless OTP generation, verification, cooldowns, and exponential lockout backoff with atomic `memoryStore` and Redis/Valkey Lua `RedisStore` (optional HMAC-SHA256 pepper and HTTP `Handler`).
- **`rbac`**: Mandatory-finalization, zero-allocation Role-Based Access Control with inheritance and multi-segment wildcard matching (`org:projects:*`).
