package pkit

import (
	"maps"
	"strings"
)

// Named returns every assignable permission identifier with its actions.
func (k *Kit) Named() (map[string]Actions, error) {
	snap, err := k.snapshot()
	if err != nil {
		return nil, err
	}

	named := make(map[string]Actions, len(snap.named))

	for _, id := range snap.named {
		named[id] = maps.Clone(snap.actions[id])
	}

	return named, nil
}

// ForUser lists the identifiers the user has stored with the methods each one
// enables. Access through AssignToAllUsers names or grants appears only in
// Validate.
func (k *Kit) ForUser(role string, permissions PermissionSet) (map[string]MethodAccess, error) {
	snap, err := k.snapshot()
	if err != nil {
		return nil, err
	}

	if _, err := checkIdentity(snap, role, permissions); err != nil {
		return nil, err
	}

	result := map[string]MethodAccess{}

	for _, id := range permissions.ids {
		byMethod := snap.actions[id]

		result[id] = MethodAccess{
			Find:   byMethod[Find].Enabled,
			Update: byMethod[Update].Enabled,
			Create: byMethod[Create].Enabled,
			Remove: byMethod[Remove].Enabled,
		}
	}

	return result, nil
}

// ForRole lists every permission registered for role as a module tree, in
// registration order. Names from AssignToAllUsers and grant-only names are
// left out.
func (k *Kit) ForRole(role *Role) (RoleTree, error) {
	if role == nil || role.kit != k {
		return RoleTree{}, fail(ErrInvalidInput, "role does not belong to this kit")
	}

	snap, err := k.snapshot()
	if err != nil {
		return RoleTree{}, err
	}

	if _, err := checkIdentity(snap, role.name, PermissionSet{}); err != nil {
		return RoleTree{}, err
	}

	root := &moduleDraft{children: map[string]*moduleDraft{}}

	for _, id := range snap.named {
		ref, _ := parseID(id)

		if ref.role != role.name {
			continue
		}

		draft := root

		for _, segment := range strings.Split(ref.module, moduleSeparator) {
			draft = draft.child(segment)
		}

		draft.actions = append(draft.actions, RoleAction{Name: ref.name, Identifier: ref.name, ResourceName: id})
	}

	return RoleTree{Modules: root.nodes()}, nil
}

type moduleDraft struct {
	actions  []RoleAction
	children map[string]*moduleDraft
	order    []string
}

func (d *moduleDraft) child(segment string) *moduleDraft {
	if existing, ok := d.children[segment]; ok {
		return existing
	}

	created := &moduleDraft{children: map[string]*moduleDraft{}}
	d.children[segment] = created
	d.order = append(d.order, segment)

	return created
}

func (d *moduleDraft) nodes() []RoleModule {
	nodes := []RoleModule{}

	for _, segment := range d.order {
		draft := d.children[segment]
		actions := draft.actions

		if actions == nil {
			actions = []RoleAction{}
		}

		node := RoleModule{Name: segment, Identifier: segment, Actions: actions}

		if len(draft.order) > 0 {
			node.Modules = draft.nodes()
		}

		nodes = append(nodes, node)
	}

	return nodes
}
