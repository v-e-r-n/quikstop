package rbac

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
)

var (
	// ErrForbidden is returned when a role lacks the requested permission.
	ErrForbidden = errors.New("forbidden")
	// ErrNotFinalized is returned or panicked when a RoleSet is evaluated before being finalized.
	ErrNotFinalized = errors.New("roleset is not finalized")
	// ErrAlreadyFinalized is returned or panicked when attempting to define roles on an already finalized RoleSet.
	ErrAlreadyFinalized = errors.New("roleset is already finalized")
)

type compiledRole struct {
	exact    map[string]struct{}
	wildcard bool
	prefixes []string // prefixes without trailing "*", e.g. "org:" or "org:projects:"
	allList  []string // flattened permissions list for PermissionsFor
}

// RoleSet manages role definitions, permissions, and inheritance.
// A RoleSet must be Finalized before any evaluation queries (HasPermission, PermissionsFor, Can, Authorize).
type RoleSet struct {
	mu        sync.RWMutex
	roles     map[string]*Role
	compiled  map[string]*compiledRole
	finalized bool
}

// Role represents a defined role with explicit permissions and inherited parent roles.
type Role struct {
	Name        string
	Permissions map[string]struct{}
	Parents     []string
}

// NewRoleSet creates an empty mutable RoleSet.
func NewRoleSet() *RoleSet {
	return &RoleSet{
		roles: make(map[string]*Role),
	}
}

// RoleBuilder provides a fluent interface for configuring a role within a RoleSet.
type RoleBuilder struct {
	rs   *RoleSet
	role *Role
}

// Define registers or updates a role with an explicit list of permissions.
// Panics if the RoleSet is already finalized.
func (rs *RoleSet) Define(roleName string, permissions ...string) *RoleBuilder {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	if rs.finalized {
		panic(ErrAlreadyFinalized)
	}

	r, exists := rs.roles[roleName]
	if !exists {
		r = &Role{
			Name:        roleName,
			Permissions: make(map[string]struct{}),
			Parents:     nil,
		}
		rs.roles[roleName] = r
	}

	for _, p := range permissions {
		if p != "" {
			r.Permissions[p] = struct{}{}
		}
	}

	return &RoleBuilder{rs: rs, role: r}
}

// Inherits configures the role to inherit permissions from one or more parent roles.
// Panics if the RoleSet is already finalized.
func (b *RoleBuilder) Inherits(parentRoles ...string) *RoleBuilder {
	b.rs.mu.Lock()
	defer b.rs.mu.Unlock()

	if b.rs.finalized {
		panic(ErrAlreadyFinalized)
	}

	for _, parent := range parentRoles {
		if parent != "" {
			b.role.Parents = append(b.role.Parents, parent)
		}
	}
	return b
}

// Define continues the fluent chain to define another role.
func (b *RoleBuilder) Define(roleName string, permissions ...string) *RoleBuilder {
	return b.rs.Define(roleName, permissions...)
}

// Finalize freezes the RoleSet, pre-flattening all inherited permissions and wildcards for
// zero-allocation evaluation, and prevents any subsequent mutations.
func (rs *RoleSet) Finalize() *RoleSet {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.finalized {
		return rs
	}

	rs.compiled = make(map[string]*compiledRole, len(rs.roles))
	for name := range rs.roles {
		permMap := make(map[string]struct{})
		visited := make(map[string]bool)

		var collect func(n string)
		collect = func(n string) {
			if visited[n] {
				return
			}
			visited[n] = true
			r, ok := rs.roles[n]
			if !ok {
				return
			}
			for p := range r.Permissions {
				permMap[p] = struct{}{}
			}
			for _, parent := range r.Parents {
				collect(parent)
			}
		}
		collect(name)

		cr := &compiledRole{
			exact:   make(map[string]struct{}, len(permMap)),
			allList: make([]string, 0, len(permMap)),
		}
		for p := range permMap {
			cr.allList = append(cr.allList, p)
			if p == "*" {
				cr.wildcard = true
			} else if strings.HasSuffix(p, ":*") && len(p) > 2 {
				cr.prefixes = append(cr.prefixes, p[:len(p)-1]) // retain trailing ":"
			} else {
				cr.exact[p] = struct{}{}
			}
		}
		slices.Sort(cr.allList)
		rs.compiled[name] = cr
	}

	rs.finalized = true
	return rs
}

// Finalize freezes the underlying RoleSet from the builder chain.
func (b *RoleBuilder) Finalize() *RoleSet {
	return b.rs.Finalize()
}

// IsFinalized returns true if the RoleSet has been finalized.
func (rs *RoleSet) IsFinalized() bool {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.finalized
}

// PermissionsFor returns all effective permissions for a role, resolving any inheritance.
// Panics with ErrNotFinalized if the RoleSet has not been finalized.
// Returns an empty non-nil slice if the role is not defined.
func (rs *RoleSet) PermissionsFor(roleName string) []string {
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	if !rs.finalized {
		panic(ErrNotFinalized)
	}

	cr, exists := rs.compiled[roleName]
	if !exists || len(cr.allList) == 0 {
		return []string{}
	}
	out := make([]string, len(cr.allList))
	copy(out, cr.allList)
	return out
}

// HasPermission checks if a role directly or indirectly grants the given permission.
// Supports exact matches, global wildcard "*", and multi-segment prefix wildcards (e.g. "org:projects:*").
// Evaluation is zero-allocation after Finalize().
// Panics with ErrNotFinalized if the RoleSet has not been finalized.
func (rs *RoleSet) HasPermission(roleName, permission string) bool {
	rs.mu.RLock()
	if !rs.finalized {
		rs.mu.RUnlock()
		panic(ErrNotFinalized)
	}
	cr, exists := rs.compiled[roleName]
	rs.mu.RUnlock()

	if !exists || permission == "" {
		return false
	}
	if cr.wildcard {
		return true
	}
	if _, ok := cr.exact[permission]; ok {
		return true
	}
	for i := 0; i < len(cr.prefixes); i++ {
		if strings.HasPrefix(permission, cr.prefixes[i]) && len(permission) > len(cr.prefixes[i]) {
			return true
		}
	}
	return false
}

// Authorize returns nil if the role grants the permission, or ErrForbidden.
// Returns ErrNotFinalized if the RoleSet has not been finalized.
func (rs *RoleSet) Authorize(roleName, permission string) error {
	rs.mu.RLock()
	if !rs.finalized {
		rs.mu.RUnlock()
		return ErrNotFinalized
	}
	rs.mu.RUnlock()

	if rs.HasPermission(roleName, permission) {
		return nil
	}
	return ErrForbidden
}

// -----------------------------------------------------------------------------
// Context Integration
// -----------------------------------------------------------------------------

type roleContextKey struct{}

// WithRole injects a role into context.Context.
func WithRole(ctx context.Context, role string) context.Context {
	return context.WithValue(ctx, roleContextKey{}, role)
}

// RoleFromContext extracts the role from context.Context.
func RoleFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if val, ok := ctx.Value(roleContextKey{}).(string); ok {
		return val
	}
	return ""
}

// Can checks if the role stored in context satisfies the permission according to rs.
// Panics with ErrNotFinalized if the RoleSet has not been finalized.
func (rs *RoleSet) Can(ctx context.Context, permission string) bool {
	role := RoleFromContext(ctx)
	return rs.HasPermission(role, permission)
}
