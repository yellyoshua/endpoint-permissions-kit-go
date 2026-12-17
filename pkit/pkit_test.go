package pkit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/yellyoshua/endpoint-permissions-kit-go/pkit"
)

const (
	adminDashboard         = "admin::marketing.dashboard::all"
	staffDashboard         = "staff::marketing.dashboard::all"
	adminPortalsAll        = "admin::marketing.portals::all"
	staffPortalsAll        = "staff::marketing.portals::all"
	staffPortalsUpdateOnly = "staff::marketing.portals::update-only"
)

var portal = map[string]any{"id": 1, "name": "Landing", "assetId": "a-7"}

type usage struct {
	kit                  *pkit.Kit
	admin, staff, public *pkit.Role
	log                  []string
}

func setupUsage(t *testing.T, cropper bool) *usage {
	t.Helper()

	u := &usage{kit: pkit.New(pkit.Config{Cropper: cropper})}
	u.admin, u.staff, u.public = u.kit.Role("admin"), u.kit.Role("staff"), u.kit.Role("public")

	portals := u.kit.Module("marketing").Module("portals")
	all := portals.Name("all")
	updateOnly := portals.Name("update-only")

	all.Role(u.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")}})
	all.Role(u.admin).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.AllFields},
		pkit.Remove: {Enabled: true, Fields: pkit.Fields("id")},
	})
	updateOnly.Role(u.staff).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
		pkit.Update: {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
	})
	all.GrantTo(adminDashboard).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id", "name", "assetId")})
	all.GrantTo(staffDashboard).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id", "name", "assetId")})

	portals.Hook(pkit.Remove, func(_ context.Context, req pkit.HookRequest) error {
		if req.Data["status"] == "published" {
			return errors.New("published portals cannot be removed")
		}

		return nil
	})
	updateOnly.Role(u.staff).Hook(pkit.Update, func(_ context.Context, req pkit.HookRequest) error {
		if req.Scope["owner"] != req.Scope["user"] {
			return errors.New("only the owner can update this portal")
		}

		return nil
	})
	all.Role(u.staff).Hook(pkit.Find, func(context.Context, pkit.HookRequest) error {
		u.log = append(u.log, "portalsAll.staff.find")

		return nil
	})

	dashboard := u.kit.Module("marketing").Module("dashboard").Name("all")
	dashboard.Role(u.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	dashboard.Role(u.admin).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})

	account := u.kit.Module("account")
	logout := account.Module("logout").AssignToAllUsers()
	sessions := account.Module("sessions").AssignToAllUsers()

	logout.Role(u.staff).RegisterActions(pkit.Actions{pkit.Create: {Enabled: true, Fields: pkit.Fields()}})
	logout.Role(u.admin).RegisterActions(pkit.Actions{pkit.Create: {Enabled: true, Fields: pkit.Fields()}})
	sessions.Role(u.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("userId")}})
	sessions.Role(u.staff).Hook(pkit.Find, func(_ context.Context, req pkit.HookRequest) error {
		if req.Data["userId"] != req.Scope["user"] {
			return errors.New("only your own sessions can be listed")
		}

		return nil
	})

	if err := u.kit.Check(); err != nil {
		t.Fatalf("Check: %v", err)
	}

	return u
}

func (u *usage) validate(action string, method pkit.Method, role string, data map[string]any, scope map[string]any, permissions ...string) (map[string]any, error) {
	return u.kit.Validate(context.Background(), pkit.Request{
		Action:      action,
		Method:      method,
		Role:        role,
		Permissions: pkit.Permissions(permissions...),
		Data:        data,
		Scope:       scope,
	})
}

func with(base map[string]any, key string, value any) map[string]any {
	out := map[string]any{key: value}

	for k, v := range base {
		out[k] = v
	}

	return out
}

func expectCode(t *testing.T, err error, sentinel *pkit.Error) {
	t.Helper()

	if !errors.Is(err, sentinel) {
		t.Fatalf("want %s, got %v", sentinel.Code, err)
	}
}

func expectFields(t *testing.T, err error, want ...string) {
	t.Helper()

	var failure *pkit.Error

	if !errors.As(err, &failure) || failure.Code != pkit.ErrPropertiesNotAllowed.Code {
		t.Fatalf("want PROPERTIES_NOT_ALLOWED, got %v", err)
	}

	if got := slices.Collect(failure.Fields.All()); !slices.Equal(got, want) {
		t.Fatalf("fields: want %v, got %v", want, got)
	}
}

func expectOK(t *testing.T, err error) {
	t.Helper()

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestUsageExample(t *testing.T) {
	u := setupUsage(t, false)

	data, err := u.validate("marketing.portals", pkit.Find, "staff", portal, map[string]any{"user": 7}, staffDashboard)
	expectOK(t, err)

	if !reflect.DeepEqual(data, portal) {
		t.Fatalf("data: %v", data)
	}

	_, err = u.validate("marketing.portals", pkit.Find, "staff", with(portal, "internalNotes", "x"), nil, staffDashboard)
	expectFields(t, err, "internalNotes")

	_, err = u.validate("marketing.portals", pkit.Find, "admin", with(portal, "status", "x"), nil, adminDashboard)
	expectCode(t, err, pkit.ErrPropertiesNotAllowed)

	_, err = u.validate("marketing.portals", pkit.Find, "admin", with(portal, "status", "x"), nil, adminDashboard, adminPortalsAll)
	expectOK(t, err)

	u.log = nil
	_, err = u.validate("marketing.portals", pkit.Find, "staff", portal, nil, staffDashboard)
	expectOK(t, err)

	if !slices.Equal(u.log, []string{"portalsAll.staff.find"}) {
		t.Fatalf("hooks: %v", u.log)
	}

	_, err = u.validate("marketing.portals", pkit.Find, "staff", map[string]any{"status": "x"}, nil, staffDashboard, staffPortalsAll)
	expectFields(t, err, "status")

	_, err = u.validate("marketing.portals", pkit.Update, "staff", portal, nil, staffDashboard)
	expectCode(t, err, pkit.ErrMethodDisabled)

	owner := map[string]any{"user": 7, "owner": 7}
	_, err = u.validate("marketing.portals", pkit.Update, "staff", portal, owner, staffPortalsUpdateOnly)
	expectOK(t, err)

	_, err = u.validate("marketing.portals", pkit.Update, "staff", map[string]any{"description": "x"}, owner, staffPortalsUpdateOnly)
	expectFields(t, err, "description")

	_, err = u.validate("marketing.portals", pkit.Update, "staff", portal, map[string]any{"user": 7, "owner": 9}, staffPortalsUpdateOnly)
	expectCode(t, err, pkit.ErrHookFailed)

	_, err = u.validate("marketing.portals", pkit.Update, "staff", portal, nil, staffPortalsAll)
	expectCode(t, err, pkit.ErrMethodDisabled)

	_, err = u.validate("marketing.portals", pkit.Find, "admin", portal, nil)
	expectCode(t, err, pkit.ErrPermissionNotAssigned)

	_, err = u.validate("marketing.portals", pkit.Find, "staff", portal, nil, staffPortalsAll, staffPortalsUpdateOnly)
	expectCode(t, err, pkit.ErrAmbiguousPermission)

	_, err = u.validate("marketing.portals", pkit.Find, "staff", portal, nil, adminPortalsAll)
	expectCode(t, err, pkit.ErrPermissionRoleMismatch)

	_, err = u.validate("marketing.portals", pkit.Find, "staff", portal, nil, "staff::marketing.portals::legacy")
	expectCode(t, err, pkit.ErrUnknownPermission)

	_, err = u.validate("marketing.portals", pkit.Remove, "admin", map[string]any{"id": 1, "status": "published"}, nil, adminPortalsAll)
	expectFields(t, err, "status")
}

func TestCropperRemovesFieldsBeforeHooks(t *testing.T) {
	u := setupUsage(t, true)

	data, err := u.validate("marketing.portals", pkit.Remove, "admin", map[string]any{"id": 1, "status": "published"}, nil, adminPortalsAll)
	expectOK(t, err)

	if !reflect.DeepEqual(data, map[string]any{"id": 1}) {
		t.Fatalf("data: %v", data)
	}
}

func TestAssignToAllUsers(t *testing.T) {
	u := setupUsage(t, false)

	_, err := u.validate("account.logout", pkit.Create, "staff", map[string]any{}, nil, staffDashboard)
	expectOK(t, err)

	_, err = u.validate("account.logout", pkit.Create, "admin", nil, nil)
	expectOK(t, err)

	_, err = u.validate("account.logout", pkit.Create, "public", nil, nil)
	expectCode(t, err, pkit.ErrPermissionNotAssigned)

	_, err = u.validate("account.sessions", pkit.Find, "staff", map[string]any{"userId": 7}, map[string]any{"user": 7}, staffDashboard)
	expectOK(t, err)

	_, err = u.validate("account.sessions", pkit.Find, "staff", map[string]any{"userId": 9}, map[string]any{"user": 7}, staffDashboard)
	expectCode(t, err, pkit.ErrHookFailed)

	_, err = u.validate("account.sessions", pkit.Find, "staff", nil, nil, "staff::account.sessions::required")
	expectCode(t, err, pkit.ErrUnknownPermission)

	bad := pkit.New(pkit.Config{})
	bad.Module("account").Name("required")
	expectCode(t, bad.Check(), pkit.ErrInvalidDefinition)
}

func TestViews(t *testing.T) {
	u := setupUsage(t, false)

	access, err := u.kit.ForUser("staff", pkit.Permissions(staffDashboard))
	expectOK(t, err)

	if !reflect.DeepEqual(access, map[string]pkit.MethodAccess{staffDashboard: {Find: true}}) {
		t.Fatalf("ForUser: %v", access)
	}

	named, err := u.kit.Named()
	expectOK(t, err)

	ids := slices.Sorted(func(yield func(string) bool) {
		for id := range named {
			if !yield(id) {
				return
			}
		}
	})

	if want := []string{adminDashboard, adminPortalsAll, staffDashboard, staffPortalsAll, staffPortalsUpdateOnly}; !slices.Equal(ids, want) {
		t.Fatalf("Named: %v", ids)
	}

	tree, err := u.kit.ForRole(u.staff)
	expectOK(t, err)

	got, _ := json.Marshal(tree)
	want := `{"modules":[{"name":"marketing","identifier":"marketing","actions":[],"modules":[` +
		`{"name":"portals","identifier":"portals","actions":[` +
		`{"name":"all","identifier":"all","resourceName":"staff::marketing.portals::all"},` +
		`{"name":"update-only","identifier":"update-only","resourceName":"staff::marketing.portals::update-only"}]},` +
		`{"name":"dashboard","identifier":"dashboard","actions":[{"name":"all","identifier":"all","resourceName":"staff::marketing.dashboard::all"}]}]}]}`

	if string(got) != want {
		t.Fatalf("ForRole:\n%s\nwant\n%s", got, want)
	}

	empty, err := u.kit.ForRole(u.public)
	expectOK(t, err)

	if got, _ := json.Marshal(empty); string(got) != `{"modules":[]}` {
		t.Fatalf("empty ForRole: %s", got)
	}

	_, err = u.kit.ForRole(pkit.New(pkit.Config{}).Role("staff"))
	expectCode(t, err, pkit.ErrInvalidInput)

	_, err = u.kit.ForUser("nobody", pkit.Permissions())
	expectCode(t, err, pkit.ErrUnknownRole)
}

type inventory struct {
	kit                  *pkit.Kit
	admin, staff, public *pkit.Role
}

const (
	staffReports         = "staff::inventory.reports::all"
	adminReports         = "admin::inventory.reports::all"
	staffItemsAll        = "staff::inventory.items::all"
	adminItemsAll        = "admin::inventory.items::all"
	staffItemsUpdateOnly = "staff::inventory.items::update-only"
)

func setupInventory(t *testing.T) *inventory {
	t.Helper()

	inv := &inventory{kit: pkit.New(pkit.Config{})}
	inv.admin, inv.staff, inv.public = inv.kit.Role("admin"), inv.kit.Role("staff"), inv.kit.Role("public")

	items := inv.kit.Module("inventory").Module("items")
	all := items.Name("all")
	updateOnly := items.Name("update-only")
	reports := inv.kit.Module("inventory").Module("reports").Name("all")

	all.Role(inv.staff).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
		pkit.Update: {Enabled: true, Fields: pkit.Fields("id", "name", "description")},
		pkit.Create: {Enabled: false, Fields: pkit.Fields()},
	})
	all.Role(inv.admin).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.AllFields},
		pkit.Update: {Enabled: true, Fields: pkit.AllFields},
		pkit.Create: {Enabled: true, Fields: pkit.Fields("name", "link")},
		pkit.Remove: {Enabled: true, Fields: pkit.Fields("id")},
	})
	all.Role(inv.public).RegisterActions(pkit.Actions{pkit.Find: {Enabled: false, Fields: pkit.Fields()}})
	updateOnly.Role(inv.staff).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
		pkit.Update: {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
	})
	all.GrantTo(adminReports).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id", "name", "assetId")})
	all.GrantTo(staffReports).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id", "name", "assetId")})
	reports.Role(inv.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	reports.Role(inv.admin).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})

	return inv
}

func (inv *inventory) validate(action string, method pkit.Method, role string, data map[string]any, permissions ...string) error {
	_, err := inv.kit.Validate(context.Background(), pkit.Request{Action: action, Method: method, Role: role, Permissions: pkit.Permissions(permissions...), Data: data})

	return err
}

func TestDenialOrder(t *testing.T) {
	inv := setupInventory(t)
	items := "inventory.items"

	cases := []struct {
		err  error
		want *pkit.Error
	}{
		{inv.validate(items, "delete", "staff", nil), pkit.ErrInvalidInput},
		{inv.validate(items, pkit.Find, "nobody", nil, staffReports), pkit.ErrUnknownRole},
		{inv.validate(items, pkit.Find, "", nil), pkit.ErrUnknownRole},
		{inv.validate(items, pkit.Find, "staff", nil, "staff::x"), pkit.ErrInvalidInput},
		{inv.validate("x.y", pkit.Find, "staff", nil, adminReports), pkit.ErrPermissionRoleMismatch},
		{inv.validate(items, pkit.Find, "staff", nil, staffReports, "staff::inventory.items::old"), pkit.ErrUnknownPermission},
		{inv.validate(items, pkit.Find, "staff", nil, "admin::inventory.items::update-only"), pkit.ErrPermissionRoleMismatch},
		{inv.validate("x.y", pkit.Find, "staff", nil, staffReports), pkit.ErrUnknownAction},
		{inv.validate(items, pkit.Find, "staff", nil, staffItemsAll, staffItemsUpdateOnly), pkit.ErrAmbiguousPermission},
		{inv.validate(items, pkit.Find, "admin", nil), pkit.ErrPermissionNotAssigned},
		{inv.validate(items, pkit.Update, "staff", map[string]any{"id": 1}, staffReports), pkit.ErrMethodDisabled},
		{inv.validate(items, pkit.Remove, "staff", map[string]any{"id": 1}, staffItemsAll), pkit.ErrMethodDisabled},
		{inv.validate(items, pkit.Find, "public", nil, "public::inventory.items::all"), pkit.ErrMethodDisabled},
	}

	for index, c := range cases {
		if !errors.Is(c.err, c.want) {
			t.Errorf("case %d: want %s, got %v", index, c.want.Code, c.err)
		}
	}
}

func TestGrants(t *testing.T) {
	inv := setupInventory(t)
	data := map[string]any{"id": 1, "name": "x", "assetId": "a"}

	expectOK(t, inv.validate("inventory.items", pkit.Find, "admin", data, adminReports))
	expectFields(t, inv.validate("inventory.items", pkit.Find, "admin", map[string]any{"id": 1, "internalNotes": "x"}, adminReports), "internalNotes")
	expectOK(t, inv.validate("inventory.items", pkit.Find, "staff", data, staffReports))
	expectOK(t, inv.validate("inventory.items", pkit.Find, "admin", map[string]any{"internalNotes": "x"}, adminReports, adminItemsAll))
}

func TestGrantUnionAndOneHop(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")
	target := kit.Module("target").Name("all")
	source := kit.Module("source").Name("all")
	other := kit.Module("other").Name("all")

	target.Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	source.Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	other.Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	target.GrantTo("staff::other::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("name", "extra")})
	target.GrantTo("staff::source::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id", "name")})

	runs := 0
	target.Hook(pkit.Find, func(context.Context, pkit.HookRequest) error {
		runs++

		return nil
	})

	_, err := kit.Validate(context.Background(), pkit.Request{
		Action: "target", Method: pkit.Find, Role: "staff",
		Permissions: pkit.Permissions("staff::source::all", "staff::other::all"),
		Data:        map[string]any{"id": 1, "name": "x", "extra": true},
	})
	expectOK(t, err)

	if runs != 1 {
		t.Fatalf("hook ran %d times", runs)
	}

	_, err = kit.Validate(context.Background(), pkit.Request{
		Action: "target", Method: pkit.Find, Role: "staff",
		Permissions: pkit.Permissions("staff::source::all", "staff::target::all"),
		Data:        map[string]any{"id": 1, "name": "x"},
	})
	expectFields(t, err, "name")
}

func TestHooks(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")
	module := kit.Module("orders")
	name := module.Name("all")
	var order []string
	var seen pkit.HookRequest

	name.Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})

	module.Hook(pkit.Find, func(context.Context, pkit.HookRequest) error {
		order = append(order, "module")

		return errors.New("first")
	})
	name.Role(staff).Hook(pkit.Find, func(_ context.Context, req pkit.HookRequest) error {
		order = append(order, "role")
		seen = req

		return errors.New("second")
	})
	name.Hook(pkit.Find, func(context.Context, pkit.HookRequest) error {
		order = append(order, "name")

		return nil
	})

	_, err := kit.Validate(context.Background(), pkit.Request{Action: "orders", Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions("staff::orders::all")})
	expectCode(t, err, pkit.ErrHookFailed)

	if !slices.Equal(order, []string{"module", "name", "role"}) {
		t.Fatalf("order: %v", order)
	}

	if err.Error() != "pkit: HOOK_ERROR: first\npkit: HOOK_ERROR: second" {
		t.Fatalf("joined: %q", err)
	}

	if seen.Data == nil || seen.Scope == nil || !seen.Permissions.Has("staff::orders::all") {
		t.Fatalf("hook request: %+v", seen)
	}

	order = nil
	_, err = kit.Validate(context.Background(), pkit.Request{Action: "orders", Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions("staff::orders::all"), Data: map[string]any{"secret": 1}})
	expectCode(t, err, pkit.ErrPropertiesNotAllowed)

	if len(order) != 0 {
		t.Fatalf("hooks ran on denied data: %v", order)
	}
}

func nested(t *testing.T, cropper bool, paths ...string) func(map[string]any) (map[string]any, error) {
	t.Helper()

	kit := pkit.New(pkit.Config{Cropper: cropper})
	staff := kit.Role("staff")
	kit.Module("catalog").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields(paths...)}})

	return func(data map[string]any) (map[string]any, error) {
		return kit.Validate(context.Background(), pkit.Request{Action: "catalog", Method: pkit.Update, Role: "staff", Permissions: pkit.Permissions("staff::catalog::all"), Data: data})
	}
}

func TestNestedProperties(t *testing.T) {
	literal := nested(t, false, "unicorn.name")
	_, err := literal(map[string]any{"unicorn": map[string]any{"name": "Rainbow Dash"}})
	expectOK(t, err)
	_, err = literal(map[string]any{"unicorn": map[string]any{"name": "x", "color": "y"}})
	expectFields(t, err, "unicorn.color")

	wildcard := nested(t, false, "unicorn.*")
	_, err = wildcard(map[string]any{"unicorn": map[string]any{"name": "x", "color": "y"}})
	expectOK(t, err)
	_, err = wildcard(map[string]any{"unicorn": map[string]any{"treasures": []any{map[string]any{"id": 1}}}})
	expectFields(t, err, "unicorn.treasures.id")
	_, err = wildcard(map[string]any{"unicorn": map[string]any{"treasures": map[string]any{}}})
	expectOK(t, err)

	ids := nested(t, false, "unicorn.treasures.id")
	_, err = ids(map[string]any{"unicorn": map[string]any{"treasures": []any{map[string]any{"id": 1, "secret": "s"}, map[string]any{"id": 2, "secret": "t"}}}})
	expectFields(t, err, "unicorn.treasures.secret")

	leaf := nested(t, false, "unicorn")
	_, err = leaf(map[string]any{"unicorn": map[string]any{}})
	expectOK(t, err)
	_, err = leaf(map[string]any{"unicorn": []any{}})
	expectOK(t, err)
	_, err = leaf(map[string]any{"unicorn": map[string]any{"name": "x"}})
	expectFields(t, err, "unicorn.name")

	arrays := nested(t, false, "tags", "matrix")
	_, err = arrays(map[string]any{"tags": []any{"a", "b"}, "matrix": []any{[]any{1, 2}, []any{3}}})
	expectOK(t, err)
	_, err = arrays(map[string]any{"tags": []any{map[string]any{"label": "a"}}})
	expectFields(t, err, "tags.label")

	dotted := nested(t, false, "a.b")
	_, err = dotted(map[string]any{"a.b": 1})
	expectFields(t, err, "a.b")
}

func TestCrop(t *testing.T) {
	validate := nested(t, true, "id", "unicorn.treasures.id")
	treasures := []any{map[string]any{"id": 1, "secret": "s"}, map[string]any{"secret": "t"}}
	data := map[string]any{"id": 7, "secret": "s", "unicorn": map[string]any{"color": "c", "treasures": treasures}}

	got, err := validate(data)
	expectOK(t, err)

	want := map[string]any{"id": 7, "unicorn": map[string]any{"treasures": []any{map[string]any{"id": 1}}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("crop: %v", got)
	}

	if len(treasures) != 2 || len(data) != 3 {
		t.Fatal("crop mutated the request data")
	}

	empty := nested(t, true, "unicorn")

	got, err = empty(map[string]any{"unicorn": map[string]any{}, "other": 1})
	expectOK(t, err)

	if !reflect.DeepEqual(got, map[string]any{"unicorn": map[string]any{}}) {
		t.Fatalf("crop empty container: %v", got)
	}

	got, err = empty(map[string]any{"other": 1})
	expectOK(t, err)

	if !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("crop nothing: %v", got)
	}
}

func TestReservedFields(t *testing.T) {
	kit := pkit.New(pkit.Config{ReservedFields: pkit.Fields("id", "updatedAt")})
	staff := kit.Role("staff")
	kit.Module("catalog").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields("name")}})

	_, err := kit.Validate(context.Background(), pkit.Request{Action: "catalog", Method: pkit.Update, Role: "staff", Permissions: pkit.Permissions("staff::catalog::all"), Data: map[string]any{"id": 1, "updatedAt": "t", "name": "n"}})
	expectOK(t, err)

	expectCode(t, pkit.New(pkit.Config{ReservedFields: pkit.Fields("a..b")}).Check(), pkit.ErrInvalidDefinition)
	expectCode(t, pkit.New(pkit.Config{ReservedFields: pkit.AllFields}).Check(), pkit.ErrInvalidDefinition)
}

func TestHostileData(t *testing.T) {
	validate := nested(t, false, "a")

	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	_, err := validate(map[string]any{"a": 1, "loop": cyclic})
	expectFields(t, err, "loop.self")

	deep := map[string]any{}
	cursor := deep
	for range 1100 {
		next := map[string]any{}
		cursor["n"] = next
		cursor = next
	}
	cursor["leaf"] = 1

	_, err = validate(map[string]any{"a": deep})
	expectCode(t, err, pkit.ErrValidation)

	crop := nested(t, true, "a")
	_, err = crop(map[string]any{"a": 1, "loop": cyclic})
	expectCode(t, err, pkit.ErrValidation)

	_, err = crop(map[string]any{"a": cyclic})
	expectCode(t, err, pkit.ErrValidation)
}

func TestRegistrationErrors(t *testing.T) {
	cases := map[string]struct {
		register func(*pkit.Kit, *pkit.Role)
		want     *pkit.Error
	}{
		"duplicate actions": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("m").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})
			k.Module("m").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})
		}, pkit.ErrDuplicateRegistration},
		"duplicate grant": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("s").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})
			k.Module("m").Name("all").GrantTo("staff::s::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
			k.Module("m").Name("all").GrantTo("staff::s::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
		}, pkit.ErrDuplicateRegistration},
		"unknown method": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("m").Name("all").Role(r).RegisterActions(pkit.Actions{"delete": {Enabled: true}})
		}, pkit.ErrInvalidDefinition},
		"index in path": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("m").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields("treasures[0]")}})
		}, pkit.ErrInvalidDefinition},
		"leading wildcard": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("m").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields("*.name")}})
		}, pkit.ErrInvalidDefinition},
		"duplicate path": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("m").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields("id", "id")}})
		}, pkit.ErrInvalidDefinition},
		"wildcard grant": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("s").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})
			k.Module("m").Name("all").GrantTo("staff::s::all").RegisterActions(pkit.Grants{pkit.Find: pkit.AllFields})
		}, pkit.ErrInvalidDefinition},
		"grant to undeclared role": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("m").Name("all").GrantTo("ghost::s::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
		}, pkit.ErrRoleNotDeclared},
		"self grant": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("m").Name("all").GrantTo("staff::m::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
		}, pkit.ErrInvalidDefinition},
		"grant from nothing": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("m").Name("all").GrantTo("staff::s::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
		}, pkit.ErrInvalidDefinition},
		"grant of undeclared method": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("s").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})
			k.Module("m").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})
			k.Module("m").Name("all").GrantTo("staff::s::all").RegisterActions(pkit.Grants{pkit.Update: pkit.Fields("id")})
		}, pkit.ErrInvalidDefinition},
		"name with only hooks": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("m").Name("all").Hook(pkit.Find, func(context.Context, pkit.HookRequest) error { return nil })
		}, pkit.ErrInvalidDefinition},
		"module with only hooks": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("m").Hook(pkit.Find, func(context.Context, pkit.HookRequest) error { return nil })
		}, pkit.ErrInvalidDefinition},
		"role hook without access": {func(k *pkit.Kit, r *pkit.Role) {
			k.Module("m").Name("all").Role(r).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})
			k.Module("m").Name("all").Role(r).Hook(pkit.Update, func(context.Context, pkit.HookRequest) error { return nil })
		}, pkit.ErrInvalidDefinition},
		"nil hook": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("m").Hook(pkit.Find, nil)
		}, pkit.ErrInvalidDefinition},
		"invalid segment": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("a.b")
		}, pkit.ErrInvalidDefinition},
		"invalid role": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Role("*")
		}, pkit.ErrInvalidDefinition},
		"foreign role": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("m").Name("all").Role(pkit.New(pkit.Config{}).Role("staff"))
		}, pkit.ErrInvalidDefinition},
		"nil role": {func(k *pkit.Kit, _ *pkit.Role) {
			k.Module("m").Name("all").Role(nil)
		}, pkit.ErrInvalidDefinition},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			kit := pkit.New(pkit.Config{})
			c.register(kit, kit.Role("staff"))

			err := kit.Check()
			expectCode(t, err, c.want)

			_, err = kit.Validate(context.Background(), pkit.Request{Action: "m", Method: pkit.Find, Role: "staff"})
			expectCode(t, err, pkit.ErrValidation)
			expectCode(t, err, c.want)
		})
	}
}

func TestFailedRegistrationCreatesNothing(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")
	kit.Module("m").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}, pkit.Update: {Enabled: true, Fields: pkit.Fields("")}})

	kit.Module("m").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})

	err := kit.Check()
	expectCode(t, err, pkit.ErrInvalidDefinition)

	if errors.Is(err, pkit.ErrDuplicateRegistration) {
		t.Fatalf("the failed registration was kept: %v", err)
	}
}

func TestBuildersAreCached(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")

	module, sub := kit.Module("a"), kit.Module("a").Module("b")
	name, role := module.Name("all"), module.Name("all").Role(staff)

	if kit.Role("staff") != staff || kit.Module("a") != module || module.Module("b") != sub {
		t.Fatal("module or role builders are not cached")
	}

	if module.Name("all") != name || name.Role(staff) != role {
		t.Fatal("name or role builders are not cached")
	}
}

func TestSnapshotRefreshesAfterRegistration(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")
	kit.Module("a").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})

	_, err := kit.Validate(context.Background(), pkit.Request{Action: "b", Method: pkit.Find, Role: "staff"})
	expectCode(t, err, pkit.ErrUnknownAction)

	kit.Module("b").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})

	_, err = kit.Validate(context.Background(), pkit.Request{Action: "b", Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions("staff::b::all")})
	expectOK(t, err)
}

func TestConcurrentUse(t *testing.T) {
	inv := setupInventory(t)
	var wg sync.WaitGroup

	for index := range 50 {
		wg.Add(2)

		go func() {
			defer wg.Done()

			if err := inv.validate("inventory.items", pkit.Find, "staff", map[string]any{"id": 1}, staffItemsAll); err != nil {
				t.Error(err)
			}
		}()

		go func() {
			defer wg.Done()

			inv.kit.Module("extra").Name(fmt.Sprintf("n%d", index)).Role(inv.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true}})
			_, _ = inv.kit.ForRole(inv.staff)
		}()
	}

	wg.Wait()
	expectOK(t, inv.kit.Check())
}
