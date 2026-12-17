package pkit

import (
	"fmt"
	"slices"
	"strings"
)

// ModuleBuilder registers the names and hooks of one module path.
type ModuleBuilder struct {
	kit     *Kit
	path    string
	broken  bool
	modules map[string]*ModuleBuilder
	names   map[string]*NameBuilder
}

// NameBuilder registers the roles, grants and hooks of one permission name.
type NameBuilder struct {
	kit    *Kit
	module string
	name   string
	broken bool
	roles  map[*Role]*RoleBuilder
}

// RoleBuilder registers the actions and hooks of one role on a name.
type RoleBuilder struct {
	kit    *Kit
	module string
	name   string
	role   string
	broken bool
}

// GrantBuilder registers what holders of a source permission reach on a name.
type GrantBuilder struct {
	kit    *Kit
	module string
	name   string
	source string
	broken bool
}

// Module returns the builder of a top-level module segment.
func (k *Kit) Module(segment string) *ModuleBuilder {
	k.mu.Lock()
	defer k.mu.Unlock()

	return k.moduleBuilder(k.builders, "", segment, false)
}

func (k *Kit) moduleBuilder(cache map[string]*ModuleBuilder, parent, segment string, broken bool) *ModuleBuilder {
	if existing, ok := cache[segment]; ok {
		return existing
	}

	path := segment
	if parent != "" {
		path = parent + moduleSeparator + segment
	}

	if !broken && !validSegment(segment) {
		k.record(fail(ErrInvalidDefinition, "invalid module segment: %q", segment))
		broken = true
	}

	created := &ModuleBuilder{kit: k, path: path, broken: broken, modules: map[string]*ModuleBuilder{}, names: map[string]*NameBuilder{}}
	cache[segment] = created

	return created
}

// Module returns the builder of a submodule.
func (m *ModuleBuilder) Module(segment string) *ModuleBuilder {
	m.kit.mu.Lock()
	defer m.kit.mu.Unlock()

	return m.kit.moduleBuilder(m.modules, m.path, segment, m.broken)
}

// Name returns the builder of a permission name of this module.
func (m *ModuleBuilder) Name(name string) *NameBuilder {
	m.kit.mu.Lock()
	defer m.kit.mu.Unlock()

	if name == requiredName {
		m.kit.record(fail(ErrInvalidDefinition, "permission name %s is reserved: use AssignToAllUsers()", name))

		return &NameBuilder{kit: m.kit, module: m.path, name: name, broken: true, roles: map[*Role]*RoleBuilder{}}
	}

	return m.nameBuilder(name)
}

// AssignToAllUsers returns the builder of the name every user of a role holds
// without storing it.
func (m *ModuleBuilder) AssignToAllUsers() *NameBuilder {
	m.kit.mu.Lock()
	defer m.kit.mu.Unlock()

	return m.nameBuilder(requiredName)
}

func (m *ModuleBuilder) nameBuilder(name string) *NameBuilder {
	if existing, ok := m.names[name]; ok {
		return existing
	}

	broken := m.broken

	if !broken && !validLabel(name) {
		m.kit.record(fail(ErrInvalidDefinition, "invalid permission name: %q", name))
		broken = true
	}

	created := &NameBuilder{kit: m.kit, module: m.path, name: name, broken: broken, roles: map[*Role]*RoleBuilder{}}
	m.names[name] = created

	return created
}

// Hook runs fn on every request for method on any name of this module.
func (m *ModuleBuilder) Hook(method Method, fn HookFunc) *ModuleBuilder {
	m.kit.mu.Lock()
	defer m.kit.mu.Unlock()

	if m.broken || !m.kit.checkHook(method, fn) {
		return m
	}

	entry := m.kit.moduleEntry(m.path)
	entry.hooks[method] = append(entry.hooks[method], fn)
	m.kit.changed()

	return m
}

// Role returns the builder of a role on this name.
func (n *NameBuilder) Role(role *Role) *RoleBuilder {
	n.kit.mu.Lock()
	defer n.kit.mu.Unlock()

	if existing, ok := n.roles[role]; ok {
		return existing
	}

	broken := n.broken

	if !broken {
		switch {
		case role == nil:
			n.kit.record(fail(ErrInvalidDefinition, "role is nil on %s", buildID("?", n.module, n.name)))
			broken = true
		case role.kit != n.kit:
			n.kit.record(fail(ErrInvalidDefinition, "role %s belongs to another kit", role.name))
			broken = true
		case n.kit.roles[role.name] != role:
			broken = true
		}
	}

	name := ""
	if role != nil {
		name = role.name
	}

	created := &RoleBuilder{kit: n.kit, module: n.module, name: n.name, role: name, broken: broken}
	n.roles[role] = created

	return created
}

// GrantTo returns the builder of what holders of permissionID reach on this name.
func (n *NameBuilder) GrantTo(permissionID string) *GrantBuilder {
	return &GrantBuilder{kit: n.kit, module: n.module, name: n.name, source: permissionID, broken: n.broken}
}

// Hook runs fn on every request for method on this name, whatever the role.
func (n *NameBuilder) Hook(method Method, fn HookFunc) *NameBuilder {
	n.kit.mu.Lock()
	defer n.kit.mu.Unlock()

	if n.broken || !n.kit.checkHook(method, fn) {
		return n
	}

	entry := n.kit.nameEntry(n.module, n.name)
	entry.hooks[method] = append(entry.hooks[method], fn)
	n.kit.changed()

	return n
}

// RegisterActions registers what this role may do on the name.
func (r *RoleBuilder) RegisterActions(actions Actions) *RoleBuilder {
	r.kit.mu.Lock()
	defer r.kit.mu.Unlock()

	if r.broken {
		return r
	}

	if actions == nil {
		r.kit.record(fail(ErrInvalidDefinition, "RegisterActions expects actions, received nil"))

		return r
	}

	checked, err := readActions(actions)
	if err != nil {
		r.kit.record(err)

		return r
	}

	if owner, ok := r.kit.modules[r.module]; ok {
		if entry, ok := owner.names[r.name]; ok {
			if _, ok := entry.actions[r.role]; ok {
				r.kit.record(fail(ErrDuplicateRegistration, "%s already has registered actions", buildID(r.role, r.module, r.name)))

				return r
			}
		}
	}

	entry := r.kit.nameEntry(r.module, r.name)
	entry.actions[r.role] = checked
	entry.actionOrder = append(entry.actionOrder, r.role)
	r.kit.changed()

	return r
}

// Hook runs fn on every request of this role for method on the name.
func (r *RoleBuilder) Hook(method Method, fn HookFunc) *RoleBuilder {
	r.kit.mu.Lock()
	defer r.kit.mu.Unlock()

	if r.broken || !r.kit.checkHook(method, fn) {
		return r
	}

	entry := r.kit.nameEntry(r.module, r.name)
	perRole, ok := entry.roleHooks[r.role]

	if !ok {
		perRole = map[Method][]HookFunc{}
		entry.roleHooks[r.role] = perRole
		entry.roleHooksOrder = append(entry.roleHooksOrder, r.role)
	}

	perRole[method] = append(perRole[method], fn)
	r.kit.changed()

	return r
}

// RegisterActions registers the methods and fields the grant opens.
func (g *GrantBuilder) RegisterActions(grants Grants) *GrantBuilder {
	g.kit.mu.Lock()
	defer g.kit.mu.Unlock()

	if g.broken {
		return g
	}

	if grants == nil {
		g.kit.record(fail(ErrInvalidDefinition, "RegisterActions expects grants, received nil"))

		return g
	}

	source, ok := parseID(g.source)

	switch {
	case !ok:
		g.kit.record(fail(ErrInvalidDefinition, "invalid grant identifier: %q", g.source))
	case g.kit.roles[source.role] == nil:
		g.kit.record(fail(ErrRoleNotDeclared, "role %s of grant %s is not declared", source.role, source.id))
	case source.module == g.module && source.name == g.name:
		g.kit.record(fail(ErrInvalidDefinition, "grant %s references its own permission", source.id))
	default:
		g.register(source, grants)
	}

	return g
}

func (g *GrantBuilder) register(source reference, grants Grants) {
	fields := map[Method][]string{}

	for _, method := range sortedMethods(grants) {
		if !method.valid() {
			g.kit.record(fail(ErrInvalidDefinition, "unknown method: %s", method))

			return
		}

		if grants[method].IsAll() {
			g.kit.record(fail(ErrInvalidDefinition, "grant %s must list its properties explicitly", method))

			return
		}

		paths, err := readPaths(grants[method].paths, fmt.Sprintf("Properties of %s", method))
		if err != nil {
			g.kit.record(err)

			return
		}

		fields[method] = paths
	}

	if owner, ok := g.kit.modules[g.module]; ok {
		if entry, ok := owner.names[g.name]; ok {
			if _, ok := entry.grants[source.id]; ok {
				g.kit.record(fail(ErrDuplicateRegistration, "grant from %s on %s::%s is already registered", source.id, g.module, g.name))

				return
			}
		}
	}

	entry := g.kit.nameEntry(g.module, g.name)
	entry.grants[source.id] = &grantEntry{source: source, fields: fields}
	entry.grantOrder = append(entry.grantOrder, source.id)
	g.kit.changed()
}

func (k *Kit) checkHook(method Method, fn HookFunc) bool {
	if !method.valid() {
		k.record(fail(ErrInvalidDefinition, "unknown hook method: %q", method))

		return false
	}

	if fn == nil {
		k.record(fail(ErrInvalidDefinition, "hook for %s must be a function", method))

		return false
	}

	return true
}

func readActions(actions Actions) (Actions, error) {
	checked := Actions{}

	for _, method := range sortedMethods(actions) {
		if !method.valid() {
			return nil, fail(ErrInvalidDefinition, "unknown method: %s", method)
		}

		action := actions[method]

		if action.Fields.IsAll() {
			checked[method] = Action{Enabled: action.Enabled, Fields: AllFields}

			continue
		}

		paths, err := readPaths(action.Fields.paths, fmt.Sprintf("Properties of %s", method))
		if err != nil {
			return nil, err
		}

		checked[method] = Action{Enabled: action.Enabled, Fields: FieldSet{paths: paths}}
	}

	return checked, nil
}

func readPaths(paths []string, label string) ([]string, error) {
	seen := map[string]bool{}

	for _, path := range paths {
		if err := checkPath(path, label); err != nil {
			return nil, err
		}

		if seen[path] {
			return nil, fail(ErrInvalidDefinition, "%s: duplicate property path", label)
		}

		seen[path] = true
	}

	return paths, nil
}

func checkPath(path, label string) error {
	if path == "" {
		return fail(ErrInvalidDefinition, "%s: property paths must be non-empty strings", label)
	}

	if path == allFields {
		return fail(ErrInvalidDefinition, "%s: '*' cannot appear inside a property list", label)
	}

	segments := strings.Split(path, moduleSeparator)

	if segments[0] == allFields {
		return fail(ErrInvalidDefinition, "%s: a property path cannot start with a wildcard (%s)", label, path)
	}

	for _, segment := range segments {
		if segment == "" {
			return fail(ErrInvalidDefinition, "%s: empty segment in property path %s", label, path)
		}

		if strings.ContainsAny(segment, "[]") {
			return fail(ErrInvalidDefinition, "%s: indexes are not allowed in property path %s", label, path)
		}
	}

	return nil
}

func sortedMethods[V any](byMethod map[Method]V) []Method {
	ordered := make([]Method, 0, len(byMethod))

	for _, method := range methods {
		if _, ok := byMethod[method]; ok {
			ordered = append(ordered, method)
		}
	}

	var invalid []Method

	for method := range byMethod {
		if !method.valid() {
			invalid = append(invalid, method)
		}
	}

	slices.Sort(invalid)

	return append(ordered, invalid...)
}
