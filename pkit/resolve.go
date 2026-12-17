package pkit

import "slices"

type identity struct {
	assigned []string
	held     map[string]bool
	names    map[string]string
}

type access struct {
	entry  *nameEntry
	all    bool
	fields []string
}

func checkIdentity(snap *snapshot, role string, permissions PermissionSet) (*identity, error) {
	if !snap.roles[role] {
		return nil, fail(ErrUnknownRole, "role %q is not declared", role)
	}

	who := &identity{held: map[string]bool{}, names: map[string]string{}}

	for _, permissionID := range permissions.ids {
		ref, ok := parseID(permissionID)

		if !ok {
			return nil, fail(ErrInvalidInput, "invalid permission identifier: %s", permissionID)
		}

		if ref.role != role {
			return nil, fail(ErrPermissionRoleMismatch, "%q belongs to role %q, not the authenticated role %q", ref.id, ref.role, role)
		}

		if _, ok := snap.actions[ref.id]; !ok {
			return nil, fail(ErrUnknownPermission, "%q is not an assignable permission", ref.id)
		}

		if held, ok := who.names[ref.module]; ok && held != ref.name {
			return nil, fail(ErrAmbiguousPermission, "%q and %q are both assigned: a request names no permission name, so module %q cannot be resolved", ref.id, buildID(role, ref.module, held), ref.module)
		}

		who.add(ref)
	}

	for _, ref := range snap.requiredByRole[role] {
		if _, ok := who.names[ref.module]; !ok {
			who.add(ref)
		}
	}

	return who, nil
}

func (who *identity) add(ref reference) {
	if !who.held[ref.id] {
		who.assigned = append(who.assigned, ref.id)
		who.held[ref.id] = true
	}

	who.names[ref.module] = ref.name
}

func resolveAccess(snap *snapshot, role, modulePath string, method Method, who *identity) (*access, error) {
	name, entry, direct, err := resolveName(snap, role, modulePath, who)
	if err != nil {
		return nil, err
	}

	if entry == nil {
		return nil, fail(ErrPermissionNotAssigned, "no name of module %q is assigned or granted to role %q by the user permissions", modulePath, role)
	}

	permissionID := buildID(role, modulePath, name)

	if direct {
		action, ok := entry.actions[role][method]

		if !ok || !action.Enabled {
			return nil, fail(ErrMethodDisabled, "%q is not enabled", permissionID+"."+string(method))
		}

		return &access{entry: entry, all: action.Fields.IsAll(), fields: action.Fields.paths}, nil
	}

	var fields []string
	granted := false

	for _, sourceID := range entry.grantOrder {
		if !who.held[sourceID] {
			continue
		}

		paths, ok := entry.grants[sourceID].fields[method]
		if !ok {
			continue
		}

		granted = true

		for _, path := range paths {
			if !slices.Contains(fields, path) {
				fields = append(fields, path)
			}
		}
	}

	if !granted {
		return nil, fail(ErrMethodDisabled, "%q is not granted", permissionID+"."+string(method))
	}

	return &access{entry: entry, fields: fields}, nil
}

func resolveName(snap *snapshot, role, modulePath string, who *identity) (string, *nameEntry, bool, error) {
	owner, ok := snap.modules[modulePath]
	if !ok {
		return "", nil, false, fail(ErrUnknownAction, "module %q is not registered", modulePath)
	}

	if held, ok := who.names[modulePath]; ok {
		return held, owner.names[held], true, nil
	}

	reachedName := ""
	var reached *nameEntry

	for _, sourceID := range who.assigned {
		for _, name := range snap.grantsBySource[sourceID][modulePath] {
			if reached != nil && reachedName != name {
				return "", nil, false, fail(ErrAmbiguousPermission, "grants reach %q and %q: a request names no permission name, so module %q cannot be resolved", buildID(role, modulePath, reachedName), buildID(role, modulePath, name), modulePath)
			}

			if entry, ok := owner.names[name]; ok {
				reachedName, reached = name, entry
			}
		}
	}

	return reachedName, reached, false, nil
}
