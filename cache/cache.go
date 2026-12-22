package cache

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

var (
	// ErrNotFound is returned when a requested key does not exist or has expired.
	ErrNotFound = errors.New("cache: key not found")

	// ErrClosed is returned when an operation is performed on a closed cache.
	ErrClosed = errors.New("cache: store closed")

	// ErrInvalidDest is returned when Get is called with a destination that is not a non-nil pointer.
	ErrInvalidDest = errors.New("cache: dest must be a non-nil pointer")
)

// Cache defines the universal contract for pluggable key-value caching.
type Cache interface {
	// Get retrieves the value for key and unmarshals or assigns the result into dest.
	// Returns ErrNotFound if the key does not exist or has expired.
	Get(ctx context.Context, key string, dest any) error

	// Set stores value with the specified TTL. A TTL of 0 persists indefinitely.
	Set(ctx context.Context, key string, val any, ttl time.Duration) error

	// Delete removes a key from the cache.
	Delete(ctx context.Context, key string) error

	// Close cleans up connections or stops background sweeper goroutines.
	Close() error
}

// isImmutableValueType reports whether values of type t have pure value semantics with
// no shared mutable references (pointers, slices, maps, funcs, chans, interfaces).
func isImmutableValueType(t reflect.Type) bool {
	if t == nil {
		return true
	}
	if t == reflect.TypeOf(time.Time{}) {
		return true
	}
	switch t.Kind() {
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64,
		reflect.Complex64, reflect.Complex128,
		reflect.String:
		return true
	case reflect.Array:
		return isImmutableValueType(t.Elem())
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if !isImmutableValueType(t.Field(i).Type) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// snapshotForMemory produces an isolated copy of val for MemoryCache storage so caller
// mutations after Set or Get cannot alias or race with cached entries.
func snapshotForMemory(val any) (any, error) {
	if val == nil {
		return nil, nil
	}
	if b, ok := val.([]byte); ok {
		return bytes.Clone(b), nil
	}
	t := reflect.TypeOf(val)
	if isImmutableValueType(t) {
		return val, nil
	}
	b, err := json.Marshal(val)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// assign copies or unmarshals the source value into the destination pointer.
func assign(src, dest any) error {
	if dest == nil {
		return nil
	}

	dv := reflect.ValueOf(dest)
	if dv.Kind() != reflect.Ptr || dv.IsNil() {
		return ErrInvalidDest
	}

	// If source is raw bytes, always return a fresh copy for *[]byte or unmarshal for structured targets.
	if rawBytes, ok := src.([]byte); ok {
		if pb, ok := dest.(*[]byte); ok {
			*pb = bytes.Clone(rawBytes)
			return nil
		}
		if ps, ok := dest.(*string); ok {
			*ps = string(rawBytes)
			return nil
		}
		return json.Unmarshal(rawBytes, dest)
	}

	if rawStr, ok := src.(string); ok {
		if ps, ok := dest.(*string); ok {
			*ps = rawStr
			return nil
		}
		if pb, ok := dest.(*[]byte); ok {
			*pb = []byte(rawStr)
			return nil
		}
		return json.Unmarshal([]byte(rawStr), dest)
	}

	sv := reflect.ValueOf(src)
	elem := dv.Elem()

	// Direct assignment only for immutable value types (scalars, strings, flat value structs).
	if sv.IsValid() && isImmutableValueType(sv.Type()) {
		if sv.Type().AssignableTo(elem.Type()) {
			elem.Set(sv)
			return nil
		}
		if sv.Type().ConvertibleTo(elem.Type()) {
			elem.Set(sv.Convert(elem.Type()))
			return nil
		}
	}

	// Fallback to JSON serialization round-trip to guarantee deep isolation for mutable types.
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dest)
}
