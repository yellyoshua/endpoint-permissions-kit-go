package pkit

import (
	"errors"
	"sync"
)

// Config holds the options of a Kit.
type Config struct {
	// Cropper removes the fields a permission does not allow instead of
	// failing the request.
	Cropper bool
	// ReservedFields are allowed on every permission ("id", "updatedAt").
	ReservedFields FieldSet
}

// Kit holds the roles and permissions of one application. Its methods are
// safe for concurrent use.
type Kit struct {
	mu       sync.RWMutex
	cropper  bool
	reserved []string
	roles    map[string]*Role
	modules  map[string]*moduleEntry
	order    []string
	builders map[string]*ModuleBuilder
	errs     []error
	snap     *snapshot
	snapErr  error
}

// Role is a role declared on a Kit. Get it from Kit.Role.
type Role struct {
	kit  *Kit
	name string
}

// Name is the role name as sessions store it.
func (r *Role) Name() string {
	return r.name
}

func (r *Role) String() string {
	return r.name
}

type moduleEntry struct {
	names map[string]*nameEntry
	order []string
	hooks map[Method][]HookFunc
}

type nameEntry struct {
	actions        map[string]Actions
	actionOrder    []string
	grants         map[string]*grantEntry
	grantOrder     []string
	hooks          map[Method][]HookFunc
	roleHooks      map[string]map[Method][]HookFunc
	roleHooksOrder []string
}

type grantEntry struct {
	source reference
	fields map[Method][]string
}

// New creates an empty Kit. Declare its roles with Kit.Role.
func New(config Config) *Kit {
	kit := &Kit{
		cropper:  config.Cropper,
		roles:    map[string]*Role{},
		modules:  map[string]*moduleEntry{},
		builders: map[string]*ModuleBuilder{},
	}

	if config.ReservedFields.IsAll() {
		kit.errs = append(kit.errs, fail(ErrInvalidDefinition, "reservedFields: '*' is not a list of property paths"))

		return kit
	}

	reserved, err := readPaths(config.ReservedFields.paths, "reservedFields")
	if err != nil {
		kit.errs = append(kit.errs, err)
	}

	kit.reserved = reserved

	return kit
}

// Role declares a role, or returns the one already declared with that name.
func (k *Kit) Role(name string) *Role {
	k.mu.Lock()
	defer k.mu.Unlock()

	if existing, ok := k.roles[name]; ok {
		return existing
	}

	role := &Role{kit: k, name: name}

	if !validLabel(name) {
		k.errs = append(k.errs, fail(ErrInvalidDefinition, "invalid role: %q", name))

		return role
	}

	k.roles[name] = role
	k.snap, k.snapErr = nil, nil

	return role
}

// Check returns every registration error and runs the cross-checks that need
// all registrations loaded. Call it once at startup.
func (k *Kit) Check() error {
	_, err := k.snapshot()

	return err
}

func (k *Kit) record(err error) {
	k.errs = append(k.errs, err)
}

func (k *Kit) changed() {
	k.snap, k.snapErr = nil, nil
}

func (k *Kit) snapshot() (*snapshot, error) {
	k.mu.RLock()
	snap, err := k.snap, k.snapErr
	k.mu.RUnlock()

	if snap != nil || err != nil {
		return snap, err
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	if k.snap == nil && k.snapErr == nil {
		if len(k.errs) > 0 {
			k.snapErr = errors.Join(k.errs...)
		} else {
			k.snap, k.snapErr = buildSnapshot(k)
		}
	}

	return k.snap, k.snapErr
}

func (k *Kit) moduleEntry(modulePath string) *moduleEntry {
	if existing, ok := k.modules[modulePath]; ok {
		return existing
	}

	created := &moduleEntry{names: map[string]*nameEntry{}, hooks: map[Method][]HookFunc{}}
	k.modules[modulePath] = created
	k.order = append(k.order, modulePath)

	return created
}

func (k *Kit) nameEntry(modulePath, name string) *nameEntry {
	owner := k.moduleEntry(modulePath)

	if existing, ok := owner.names[name]; ok {
		return existing
	}

	created := &nameEntry{
		actions:   map[string]Actions{},
		grants:    map[string]*grantEntry{},
		hooks:     map[Method][]HookFunc{},
		roleHooks: map[string]map[Method][]HookFunc{},
	}
	owner.names[name] = created
	owner.order = append(owner.order, name)

	return created
}
