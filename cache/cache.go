package cache

import (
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

// assign copies or unmarshals the source value into the destination pointer.
func assign(src, dest any) error {
	if dest == nil {
		return nil
	}

	dv := reflect.ValueOf(dest)
	if dv.Kind() != reflect.Ptr || dv.IsNil() {
		return ErrInvalidDest
	}

	sv := reflect.ValueOf(src)
	elem := dv.Elem()

	// Direct assignment if types are identical or directly assignable
	if sv.IsValid() && sv.Type().AssignableTo(elem.Type()) {
		elem.Set(sv)
		return nil
	}

	// Convertible scalar assignment (e.g. int to int64)
	if sv.IsValid() && sv.Type().ConvertibleTo(elem.Type()) {
		elem.Set(sv.Convert(elem.Type()))
		return nil
	}

	// If source is already raw bytes/string and target is *[]byte or *string
	if rawBytes, ok := src.([]byte); ok {
		if pb, ok := dest.(*[]byte); ok {
			*pb = rawBytes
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

	// Fallback to JSON serialization round-trip for structs, maps, slices
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dest)
}
