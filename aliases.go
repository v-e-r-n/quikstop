package quikstop

import (
	"github.com/v-e-r-n/quikstop/cache"
	"github.com/v-e-r-n/quikstop/cors"
	"github.com/v-e-r-n/quikstop/db"
	"github.com/v-e-r-n/quikstop/events"
	"github.com/v-e-r-n/quikstop/haiku"
	"github.com/v-e-r-n/quikstop/httputil"
	"github.com/v-e-r-n/quikstop/jwt"
	"github.com/v-e-r-n/quikstop/limiter"
	"github.com/v-e-r-n/quikstop/mcfeely"
	"github.com/v-e-r-n/quikstop/otp"
	"github.com/v-e-r-n/quikstop/rbac"
)

// -----------------------------------------------------------------------------
// Haiku (quikstop/haiku)
// -----------------------------------------------------------------------------

var Haiku = haiku.Generate

// -----------------------------------------------------------------------------
// Database (quikstop/db)
// -----------------------------------------------------------------------------

type DB = db.DB
type Dialect = db.Dialect
type Binder = db.Binder

const (
	DialectSQLite3  = db.DialectSQLite3
	DialectPostgres = db.DialectPostgres
)

var (
	ConnectDB        = db.Connect
	ConnectDBContext = db.ConnectContext
)

// -----------------------------------------------------------------------------
// CORS (quikstop/cors)
// -----------------------------------------------------------------------------

type CORSConfig = cors.Config
type CORSOption = cors.Option

var (
	CORS            = cors.Handler
	WithCORSOrigins = cors.WithOrigins
	WithCORSMethods = cors.WithMethods
	WithCORSHeaders = cors.WithHeaders
)

// -----------------------------------------------------------------------------
// HTTP Utilities (quikstop/httputil)
// -----------------------------------------------------------------------------

type ErrorPayload = httputil.ErrorPayload

const MaxJSONBodyBytes = httputil.MaxJSONBodyBytes

var (
	ErrNilRequestBody = httputil.ErrNilRequestBody
	ErrBodyTooLarge   = httputil.ErrBodyTooLarge
	ErrTrailingJSON   = httputil.ErrTrailingJSON

	JSON       = httputil.JSON
	Error      = httputil.Error
	DecodeJSON = httputil.DecodeJSON
)

// -----------------------------------------------------------------------------
// JWT Authentication (quikstop/jwt)
// -----------------------------------------------------------------------------

type JWTClaims = jwt.Claims
type JWTMiddlewareOption = jwt.MiddlewareOption
type JWTContextKey = jwt.ContextKey

const (
	UserIDContextKey  = jwt.UserIDContextKey
	ScopeIDContextKey = jwt.ScopeIDContextKey
)

var (
	ErrInvalidJWTToken = jwt.ErrInvalidToken
	ErrMissingJWTToken = jwt.ErrMissingToken
	ErrWeakJWTSecret   = jwt.ErrWeakSecret

	GenerateJWT             = jwt.Generate
	GenerateJWTRefreshToken = jwt.GenerateRefreshToken
	VerifyJWT               = jwt.Verify
	VerifyJWTRefreshToken   = jwt.VerifyRefreshToken
	AuthMiddleware          = jwt.Middleware
	WithScopeHeaders        = jwt.WithScopeHeaders
	WithScopeQueryParams    = jwt.WithScopeQueryParams
	WithQueryToken          = jwt.WithQueryToken
	WithoutQueryToken       = jwt.WithoutQueryToken
	UserIDFromContext       = jwt.UserIDFromContext
	ScopeIDFromContext      = jwt.ScopeIDFromContext
)

// -----------------------------------------------------------------------------
// Rate Limiter (quikstop/limiter)
// -----------------------------------------------------------------------------

type Limiter = limiter.Limiter
type LimiterOption = limiter.Option
type LimiterOverflowPolicy = limiter.OverflowPolicy

const (
	LimiterOverflowReject   = limiter.OverflowReject
	LimiterOverflowEvictLRU = limiter.OverflowEvictLRU
)

var (
	ErrInsecureProxyListURL = limiter.ErrInsecureProxyListURL

	NewLimiter             = limiter.New
	RateLimitMiddleware    = limiter.Handler
	GetClientIP            = limiter.GetClientIP
	FetchTrustedProxies    = limiter.FetchTrustedProxies
	WithOnLimit            = limiter.WithOnLimit
	WithCleanupInterval    = limiter.WithCleanupInterval
	WithMaxClients         = limiter.WithMaxClients
	WithOverflowPolicy     = limiter.WithOverflowPolicy
	WithIPExtractor        = limiter.WithIPExtractor
	WithTrustedProxies     = limiter.WithTrustedProxies
	WithoutTrustedProxies  = limiter.WithoutTrustedProxies
	WithTrustedProxiesFrom = limiter.WithTrustedProxiesFrom
	WithHeader             = limiter.WithHeader
)

// -----------------------------------------------------------------------------
// Real-time Events & SSE (quikstop/events)
// -----------------------------------------------------------------------------

type Event = events.Event
type EventType = events.EventType
type EventPayload = events.EventPayload
type EventMeta = events.EventMeta
type ClientSession = events.ClientSession
type Connection = events.Connection
type RecipientResolver = events.RecipientResolver
type EventBus = events.EventBus
type EventBusOption = events.EventBusOption
type StreamManager = events.StreamManager
type StreamManagerOption = events.StreamManagerOption
type Dispatcher = events.Dispatcher
type DispatcherOption = events.DispatcherOption
type SSEConfig = events.SSEConfig

var (
	NewEvent              = events.NewEvent
	NewEventBus           = events.NewEventBus
	NewStreamManager      = events.NewStreamManager
	NewDispatcher         = events.NewDispatcher
	NewSSEHandler         = events.NewSSEHandler
	WithOnDrop            = events.WithOnDrop
	WithMaxConnsPerClient = events.WithMaxConnsPerClient
	WithMaxTotalConns     = events.WithMaxTotalConns
	WithDispatcherWorkers = events.WithDispatcherWorkers
	WithResolveTimeout    = events.WithResolveTimeout
)

// -----------------------------------------------------------------------------
// OTP / Passwordless (quikstop/otp)
// -----------------------------------------------------------------------------

type OTPKeeper = otp.Keeper
type OTPStore = otp.Store
type OTPAtomicVerifier = otp.AtomicVerifier
type OTPAtomicController = otp.AtomicController
type OTPRedisStore = otp.RedisStore
type OTPDeliverer = otp.Deliverer
type OTPConfig = otp.Config
type OTPTokenMetadata = otp.TokenMetadata
type OTPHandler = otp.Handler
type OTPSuccessCallback = otp.SuccessCallback

var (
	ErrMaxRetriesExceeded = otp.ErrMaxRetriesExceeded
	ErrInvalidOTPCode     = otp.ErrInvalidCode
	ErrOTPNotFound        = otp.ErrNotFound
	ErrOTPExpired         = otp.ErrExpired
	ErrOTPCooldownActive  = otp.ErrCooldownActive
	ErrOTPLockedOut       = otp.ErrLockedOut
	ErrOTPStoreFull       = otp.ErrStoreFull
	ErrInvalidRecipient   = otp.ErrInvalidRecipient

	NewOTP                   = otp.New
	NewMemoryOTPStore        = otp.NewMemoryStore
	NewBoundedMemoryOTPStore = otp.NewBoundedMemoryStore
	NewRedisOTPStore         = otp.NewRedisStore
	NewRedisOTPStoreFromURL  = otp.NewRedisStoreFromURL
	OpenOTPStore             = otp.OpenStore
	NewConsoleDeliverer      = otp.NewConsoleDeliverer
	NewOTPHandler            = otp.NewHandler
	SecureNumericGenerator   = otp.SecureNumericGenerator
)

// -----------------------------------------------------------------------------
// Email Delivery (quikstop/mcfeely)
// -----------------------------------------------------------------------------

type McFeely = mcfeely.McFeely
type ConsoleMcFeely = mcfeely.ConsoleMcFeely
type SmtpMcFeely = mcfeely.SmtpMcFeely

var (
	ErrInvalidHeaderValue = mcfeely.ErrInvalidHeaderValue
	ErrInvalidAddress     = mcfeely.ErrInvalidAddress
	ErrTLSRequired        = mcfeely.ErrTLSRequired
	ErrAuthUnsupported    = mcfeely.ErrAuthUnsupported

	NewConsoleMcFeely = mcfeely.NewConsoleMcFeely
	NewSmtpMcFeely    = mcfeely.NewSmtpMcFeely
)

// -----------------------------------------------------------------------------
// Role-Based Access Control (quikstop/rbac)
// -----------------------------------------------------------------------------

type RoleSet = rbac.RoleSet
type Role = rbac.Role
type RoleBuilder = rbac.RoleBuilder

var (
	ErrForbiddenRBAC    = rbac.ErrForbidden
	ErrNotFinalized     = rbac.ErrNotFinalized
	ErrAlreadyFinalized = rbac.ErrAlreadyFinalized

	NewRoleSet      = rbac.NewRoleSet
	WithRole        = rbac.WithRole
	RoleFromContext = rbac.RoleFromContext
)

// -----------------------------------------------------------------------------
// Cache (quikstop/cache)
// -----------------------------------------------------------------------------

type Cache = cache.Cache
type UniversalCache = cache.Cache
type TypedCache[T any] = cache.TypedCache[T]
type CacheMemoryOptions = cache.MemoryOptions
type CacheRedisOptions = cache.RedisOptions

var (
	ErrCacheNotFound    = cache.ErrNotFound
	ErrCacheClosed      = cache.ErrClosed
	ErrInvalidCacheDest = cache.ErrInvalidDest

	OpenUniversalCache      = cache.OpenUniversal
	NewUniversalMemoryCache = cache.NewMemory
	NewRedisCache           = cache.NewRedis
)

// OpenCache opens a cache from DSN and returns a type-safe generic TypedCache[T].
func OpenCache[T any](dsn string) (*TypedCache[T], error) {
	return cache.Open[T](dsn)
}

// NewMemoryCache creates a type-safe in-memory TypedCache[T].
func NewMemoryCache[T any](opts ...CacheMemoryOptions) *TypedCache[T] {
	return cache.Typed[T](cache.NewMemory(opts...))
}

// WrapTypedCache wraps an existing universal Cache instance into a TypedCache[T].
func WrapTypedCache[T any](c Cache) *TypedCache[T] {
	return cache.Typed[T](c)
}
