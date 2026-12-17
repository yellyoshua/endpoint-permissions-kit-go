package pkit

import (
	"maps"
	"slices"
)

type snapshot struct {
	roles          map[string]bool
	cropper        bool
	reserved       []string
	named          []string
	actions        map[string]Actions
	modules        map[string]*moduleEntry
	grantsBySource map[string]map[string][]string
	requiredByRole map[string][]reference
}

func buildSnapshot(k *Kit) (*snapshot, error) {
	snap := &snapshot{
		roles:          map[string]bool{},
		cropper:        k.cropper,
		reserved:       k.reserved,
		actions:        map[string]Actions{},
		modules:        map[string]*moduleEntry{},
		grantsBySource: map[string]map[string][]string{},
		requiredByRole: map[string][]reference{},
	}

	for name := range k.roles {
		snap.roles[name] = true
	}

	declared := map[string]bool{}

	for _, modulePath := range k.order {
		owner := k.modules[modulePath]
		snap.modules[modulePath] = copyModule(owner)

		for _, name := range owner.order {
			entry := owner.names[name]

			for _, role := range entry.actionOrder {
				id := buildID(role, modulePath, name)
				declared[id] = true

				if name == requiredName {
					snap.requiredByRole[role] = append(snap.requiredByRole[role], reference{id: id, role: role, module: modulePath, name: name})

					continue
				}

				snap.named = append(snap.named, id)
				snap.actions[id] = entry.actions[role]
			}
		}
	}

	for _, modulePath := range k.order {
		if err := checkModule(snap, modulePath, k.modules[modulePath], declared); err != nil {
			return nil, err
		}
	}

	return snap, nil
}

func copyModule(owner *moduleEntry) *moduleEntry {
	copied := &moduleEntry{names: map[string]*nameEntry{}, order: slices.Clone(owner.order), hooks: copyHooks(owner.hooks)}

	for name, entry := range owner.names {
		roleHooks := map[string]map[Method][]HookFunc{}

		for role, hooks := range entry.roleHooks {
			roleHooks[role] = copyHooks(hooks)
		}

		copied.names[name] = &nameEntry{
			actions:        maps.Clone(entry.actions),
			actionOrder:    slices.Clone(entry.actionOrder),
			grants:         maps.Clone(entry.grants),
			grantOrder:     slices.Clone(entry.grantOrder),
			hooks:          copyHooks(entry.hooks),
			roleHooks:      roleHooks,
			roleHooksOrder: slices.Clone(entry.roleHooksOrder),
		}
	}

	return copied
}

func copyHooks(hooks map[Method][]HookFunc) map[Method][]HookFunc {
	copied := map[Method][]HookFunc{}

	for method, fns := range hooks {
		copied[method] = slices.Clone(fns)
	}

	return copied
}

func checkModule(snap *snapshot, modulePath string, owner *moduleEntry, declared map[string]bool) error {
	if len(owner.names) == 0 {
		return fail(ErrInvalidDefinition, "%q has hooks but no registered name", modulePath)
	}

	for _, name := range owner.order {
		entry := owner.names[name]
		permissionPath := modulePath + idSeparator + name

		if len(entry.actions) == 0 && len(entry.grants) == 0 {
			return fail(ErrInvalidDefinition, "%q has no registered actions or grants", permissionPath)
		}

		if err := checkGrants(permissionPath, entry, declared); err != nil {
			return err
		}

		if err := checkRoleHooks(permissionPath, entry); err != nil {
			return err
		}

		for _, sourceID := range entry.grantOrder {
			byModule, ok := snap.grantsBySource[sourceID]

			if !ok {
				byModule = map[string][]string{}
				snap.grantsBySource[sourceID] = byModule
			}

			byModule[modulePath] = append(byModule[modulePath], name)
		}
	}

	return nil
}

func checkGrants(permissionPath string, entry *nameEntry, declared map[string]bool) error {
	for _, sourceID := range entry.grantOrder {
		if !declared[sourceID] {
			return fail(ErrInvalidDefinition, "%q: GrantTo %q references a permission with no registered actions", permissionPath, sourceID)
		}

		if len(entry.actions) == 0 {
			continue
		}

		for _, method := range sortedMethods(entry.grants[sourceID].fields) {
			if !declaresMethod(entry, method) {
				return fail(ErrInvalidDefinition, "%q: GrantTo %q grants %q, which no role declares on that permission", permissionPath, sourceID, method)
			}
		}
	}

	return nil
}

func declaresMethod(entry *nameEntry, method Method) bool {
	for _, actions := range entry.actions {
		if _, ok := actions[method]; ok {
			return true
		}
	}

	return false
}

func checkRoleHooks(permissionPath string, entry *nameEntry) error {
	for _, role := range entry.roleHooksOrder {
		for _, method := range sortedMethods(entry.roleHooks[role]) {
			if !hasAccessPath(entry, role, method) {
				return fail(ErrInvalidDefinition, "%q: hook for %q on %q has no registered actions or grant for that role", permissionPath, role, method)
			}
		}
	}

	return nil
}

func hasAccessPath(entry *nameEntry, role string, method Method) bool {
	if _, ok := entry.actions[role][method]; ok {
		return true
	}

	for _, grant := range entry.grants {
		if _, ok := grant.fields[method]; ok && grant.source.role == role {
			return true
		}
	}

	return false
}
