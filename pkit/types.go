package pkit

import (
	"context"
	"iter"
	"slices"
)

// Method is one of the four endpoint methods.
type Method string

const (
	Find   Method = "find"
	Update Method = "update"
	Create Method = "create"
	Remove Method = "remove"
)

var methods = [...]Method{Find, Update, Create, Remove}

func (m Method) valid() bool {
	return slices.Contains(methods[:], m)
}

// FieldSet is the list of property paths a permission allows. Build it with
// Fields, or use AllFields. The zero FieldSet allows no field.
type FieldSet struct {
	all   bool
	paths []string
}

// AllFields allows every field of the data.
var AllFields = FieldSet{all: true}

// Fields allows exactly these property paths ("id", "owner.name", "items.*.sku").
func Fields(paths ...string) FieldSet {
	return FieldSet{paths: slices.Clone(paths)}
}

// IsAll reports whether the set is AllFields.
func (f FieldSet) IsAll() bool {
	return f.all
}

// All yields the paths in the order they were given.
func (f FieldSet) All() iter.Seq[string] {
	return slices.Values(f.paths)
}

// Len is the number of paths.
func (f FieldSet) Len() int {
	return len(f.paths)
}

// Action is what a role may do with one method.
type Action struct {
	Enabled bool
	Fields  FieldSet
}

// Actions maps each method a role registers to its Action.
type Actions map[Method]Action

// Grants maps each method a grant opens to the fields it allows. A grant is
// always enabled and always lists its fields.
type Grants map[Method]FieldSet

// PermissionSet is the list of permission identifiers a user has stored.
type PermissionSet struct {
	ids []string
}

// Permissions builds the set from the stored identifiers ("staff::marketing.dashboard::all").
func Permissions(ids ...string) PermissionSet {
	return PermissionSet{ids: slices.Clone(ids)}
}

// All yields the identifiers in the order they were given.
func (p PermissionSet) All() iter.Seq[string] {
	return slices.Values(p.ids)
}

// Has reports whether id is in the set.
func (p PermissionSet) Has(id string) bool {
	return slices.Contains(p.ids, id)
}

// Len is the number of identifiers.
func (p PermissionSet) Len() int {
	return len(p.ids)
}

// HookFunc rejects a request by returning an error.
type HookFunc func(ctx context.Context, req HookRequest) error

// HookRequest is what a hook receives.
type HookRequest struct {
	Data        map[string]any
	Scope       map[string]any
	Permissions PermissionSet
}

// Request is one endpoint call to validate.
type Request struct {
	Action      string
	Method      Method
	Role        string
	Permissions PermissionSet
	Data        map[string]any
	Scope       map[string]any
}

// MethodAccess says which methods a stored permission enables.
type MethodAccess struct {
	Find   bool `json:"find"`
	Update bool `json:"update"`
	Create bool `json:"create"`
	Remove bool `json:"remove"`
}

// RoleTree is the catalog of permissions of a role, grouped by module.
type RoleTree struct {
	Modules []RoleModule `json:"modules"`
}

// RoleModule is one module segment of a RoleTree.
type RoleModule struct {
	Name       string       `json:"name"`
	Identifier string       `json:"identifier"`
	Actions    []RoleAction `json:"actions"`
	Modules    []RoleModule `json:"modules,omitempty"`
}

// RoleAction is one assignable permission of a RoleModule.
type RoleAction struct {
	Name         string `json:"name"`
	Identifier   string `json:"identifier"`
	ResourceName string `json:"resourceName"`
}
