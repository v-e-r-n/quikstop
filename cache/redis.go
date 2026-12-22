package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

type RedisOptions struct {
	URL         string
	DialTimeout time.Duration
}

type RedisCache struct {
	client *redis.Client
}

func normalizeRedisURL(raw string) string {
	switch {
	case strings.HasPrefix(raw, "valkeys://"):
		return "rediss://" + strings.TrimPrefix(raw, "valkeys://")
	case strings.HasPrefix(raw, "valkey://"):
		return "redis://" + strings.TrimPrefix(raw, "valkey://")
	default:
		return raw
	}
}

func mapRedisErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, redis.ErrClosed) {
		return ErrClosed
	}
	return err
}

func NewRedis(opts RedisOptions) (*RedisCache, error) {
	if opts.URL == "" {
		opts.URL = "redis://localhost:6379/0"
	}

	redisOpts, err := redis.ParseURL(normalizeRedisURL(opts.URL))
	if err != nil {
		return nil, fmt.Errorf("cache: invalid redis URL: %w", err)
	}

	if opts.DialTimeout > 0 {
		redisOpts.DialTimeout = opts.DialTimeout
	}

	rdb := redis.NewClient(redisOpts)
	return &RedisCache{client: rdb}, nil
}

func (r *RedisCache) Client() *redis.Client {
	return r.client
}

func (r *RedisCache) Get(ctx context.Context, key string, dest any) error {
	val, err := r.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return ErrNotFound
		}
		return mapRedisErr(err)
	}

	if dest == nil {
		return nil
	}

	return assign(val, dest)
}

func (r *RedisCache) Set(ctx context.Context, key string, val any, ttl time.Duration) error {
	if ttl < 0 {
		return mapRedisErr(r.client.Del(ctx, key).Err())
	}

	var data []byte
	switch v := val.(type) {
	case []byte:
		data = v
	case string:
		data = []byte(v)
	default:
		var err error
		data, err = json.Marshal(v)
		if err != nil {
			return fmt.Errorf("cache: redis json marshal error: %w", err)
		}
	}

	return mapRedisErr(r.client.Set(ctx, key, data, ttl).Err())
}

func (r *RedisCache) Delete(ctx context.Context, key string) error {
	return mapRedisErr(r.client.Del(ctx, key).Err())
}

func (r *RedisCache) Close() error {
	return r.client.Close()
}
