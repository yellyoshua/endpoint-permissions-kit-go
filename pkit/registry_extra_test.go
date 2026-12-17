package pkit_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/yellyoshua/endpoint-permissions-kit-go/pkit"
)

var registryXFindID = pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}}

func registryXAllow(context.Context, pkit.HookRequest) error {
	return nil
}

func registryXMessage(t *testing.T, err error, sentinel *pkit.Error, fragment string) {
	t.Helper()

	expectCode(t, err, sentinel)

	if !strings.Contains(err.Error(), fragment) {
		t.Fatalf("want message containing %q, got %q", fragment, err)
	}
}

func registryXKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

func registryXRole(t *testing.T, kit *pkit.Kit, role *pkit.Role) string {
	t.Helper()

	tree, err := kit.ForRole(role)
	expectOK(t, err)

	encoded, err := json.Marshal(tree)
	expectOK(t, err)

	return string(encoded)
}

func registryXActions(role, modulePath string, names ...string) string {
	nodes := []string{}

	for _, name := range names {
		nodes = append(nodes, `{"name":"`+name+`","identifier":"`+name+`","resourceName":"`+role+"::"+modulePath+"::"+name+`"}`)
	}

	return "[" + strings.Join(nodes, ",") + "]"
}

func TestRegistryRoleCatalog(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	admin := kit.Role("admin")
	kit.Module("items").Name("all").Role(admin).RegisterActions(registryXFindID)

	_, err := kit.Validate(context.Background(), pkit.Request{Action: "items", Method: pkit.Find, Role: "general"})
	expectCode(t, err, pkit.ErrUnknownRole)

	for _, name := range []string{"", "a:b", " x", "x ", "*"} {
		invalid := pkit.New(pkit.Config{})
		invalid.Role(name)

		registryXMessage(t, invalid.Check(), pkit.ErrInvalidDefinition, "invalid role")
	}
}

func TestRegistryDuplicateRegistrations(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")
	items := kit.Module("items")

	items.Name("all").Role(staff).RegisterActions(registryXFindID)
	items.Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields()}})
	items.Name("other").Role(staff).RegisterActions(registryXFindID)

	err := kit.Check()
	registryXMessage(t, err, pkit.ErrDuplicateRegistration, "already has registered actions")

	if strings.Contains(err.Error(), "items::other") {
		t.Fatalf("another name was reported as duplicate: %v", err)
	}

	inv := setupInventory(t)
	inv.kit.Module("inventory").Module("items").Name("all").GrantTo(adminReports).RegisterActions(pkit.Grants{pkit.Update: pkit.Fields()})
	expectCode(t, inv.kit.Check(), pkit.ErrDuplicateRegistration)
}

func TestRegistryInvalidDefinitions(t *testing.T) {
	unknown := pkit.New(pkit.Config{})
	unknown.Module("items").Name("all").Role(unknown.Role("staff")).RegisterActions(pkit.Actions{"list": {Enabled: true}})
	registryXMessage(t, unknown.Check(), pkit.ErrInvalidDefinition, "unknown method: list")

	for _, segment := range []string{"a.b", "a:b", " a", "a ", ""} {
		top := pkit.New(pkit.Config{})
		top.Module(segment)
		registryXMessage(t, top.Check(), pkit.ErrInvalidDefinition, "invalid module segment")

		child := pkit.New(pkit.Config{})
		child.Module("items").Module(segment)
		registryXMessage(t, child.Check(), pkit.ErrInvalidDefinition, "invalid module segment")
	}

	for _, name := range []string{"*", "a:b", " x", "x ", ""} {
		kit := pkit.New(pkit.Config{})
		kit.Module("items").Name(name)
		registryXMessage(t, kit.Check(), pkit.ErrInvalidDefinition, "invalid permission name")
	}

	for _, id := range []string{"staff::x", "staff::inventory.items::", "staff:: x::y", "staff::a..b::y", "*::x::y", "staff::x::*", "staff:::x::y"} {
		kit := pkit.New(pkit.Config{})
		kit.Role("staff")
		kit.Module("items").Name("all").GrantTo(id).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
		registryXMessage(t, kit.Check(), pkit.ErrInvalidDefinition, "invalid grant identifier")
	}
}

func TestRegistryNilActions(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	kit.Module("items").Name("all").Role(kit.Role("staff")).RegisterActions(nil)
	expectCode(t, kit.Check(), pkit.ErrInvalidDefinition)
}

func TestRegistryGrantPaths(t *testing.T) {
	inv := setupInventory(t)
	updateOnly := inv.kit.Module("inventory").Module("items").Name("update-only")
	reports := inv.kit.Module("inventory").Module("reports").Name("all")

	updateOnly.GrantTo(adminReports).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
	updateOnly.Role(inv.admin).Hook(pkit.Find, registryXAllow)
	reports.GrantTo(staffItemsAll).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	named, err := inv.kit.Named()
	expectOK(t, err)

	if _, ok := named[staffReports]; !ok {
		t.Fatalf("named misses %s", staffReports)
	}
}

func TestRegistryCrossChecks(t *testing.T) {
	grantOnly := pkit.New(pkit.Config{})
	staff := grantOnly.Role("staff")
	grantOnly.Module("reports").Name("all").Role(staff).RegisterActions(registryXFindID)
	grantOnly.Module("items").Name("all").GrantTo("staff::reports::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	named, err := grantOnly.Named()
	expectOK(t, err)

	if keys := registryXKeys(named); !slices.Equal(keys, []string{"staff::reports::all"}) {
		t.Fatalf("named: %v", keys)
	}

	kit := pkit.New(pkit.Config{})
	staff, admin := kit.Role("staff"), kit.Role("admin")
	items := kit.Module("items").Name("all")

	items.Role(staff).RegisterActions(registryXFindID)
	items.GrantTo("staff::reports::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	_, err = kit.Named()
	expectCode(t, err, pkit.ErrInvalidDefinition)

	kit.Module("reports").Name("all").Role(admin).RegisterActions(registryXFindID)

	_, err = kit.Named()
	expectCode(t, err, pkit.ErrInvalidDefinition)

	kit.Module("reports").Name("all").Role(staff).RegisterActions(registryXFindID)

	named, err = kit.Named()
	expectOK(t, err)

	if _, ok := named["staff::reports::all"]; !ok {
		t.Fatal("named misses staff::reports::all")
	}

	items.GrantTo("admin::reports::all").RegisterActions(pkit.Grants{pkit.Remove: pkit.Fields("id")})

	_, err = kit.Named()
	expectCode(t, err, pkit.ErrInvalidDefinition)

	inv := setupInventory(t)
	inv.kit.Module("inventory").Module("items").Name("update-only").Role(inv.public).Hook(pkit.Find, registryXAllow)

	_, err = inv.kit.Named()
	expectCode(t, err, pkit.ErrInvalidDefinition)

	_, err = inv.kit.ForUser("staff", pkit.Permissions())
	expectCode(t, err, pkit.ErrInvalidDefinition)
}

func TestRegistryCopiesDefinitions(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	paths := []string{"id"}

	kit.Module("items").Name("all").Role(kit.Role("staff")).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields(paths...)}})
	paths[0] = "secret"

	named, err := kit.Named()
	expectOK(t, err)

	if got := slices.Collect(named["staff::items::all"][pkit.Find].Fields.All()); !slices.Equal(got, []string{"id"}) {
		t.Fatalf("fields: %v", got)
	}
}

func TestRegistryBuilderChaining(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")
	items := kit.Module("items")
	itemsAll := items.Name("all")
	role := itemsAll.Role(staff)
	registerActions, hook := role.RegisterActions, role.Hook

	if registerActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}, pkit.Update: {Enabled: true, Fields: pkit.Fields("id")}}) != role {
		t.Fatal("RegisterActions does not return its builder")
	}

	if hook(pkit.Find, registryXAllow) != role || itemsAll.Hook(pkit.Find, registryXAllow) != itemsAll || items.Hook(pkit.Find, registryXAllow) != items {
		t.Fatal("Hook does not return its builder")
	}

	readOnlyRole := items.Name("read-only").Role
	readOnlyRole(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("name")}})

	defineChild := items.Module
	defineChild("reports").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("name")}})

	named, err := kit.Named()
	expectOK(t, err)

	if keys := registryXKeys(named); !slices.Equal(keys, []string{"staff::items.reports::all", "staff::items::all", "staff::items::read-only"}) {
		t.Fatalf("named: %v", keys)
	}

	if _, ok := named["staff::items::all"][pkit.Update]; !ok {
		t.Fatal("all misses update")
	}

	if _, ok := named["staff::items::read-only"][pkit.Update]; ok {
		t.Fatal("read-only has update")
	}
}

func TestPermissionsNamedCatalog(t *testing.T) {
	inv := setupInventory(t)

	named, err := inv.kit.Named()
	expectOK(t, err)

	want := []string{adminItemsAll, adminReports, "public::inventory.items::all", staffItemsAll, staffItemsUpdateOnly, staffReports}
	slices.Sort(want)

	if keys := registryXKeys(named); !slices.Equal(keys, want) {
		t.Fatalf("named: %v", keys)
	}

	wantActions := pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
		pkit.Update: {Enabled: true, Fields: pkit.Fields("id", "name", "description")},
		pkit.Create: {Enabled: false, Fields: pkit.Fields()},
	}

	if !reflect.DeepEqual(named[staffItemsAll], wantActions) {
		t.Fatalf("actions: %+v", named[staffItemsAll])
	}

	if _, ok := named["admin::inventory.items::update-only"]; ok {
		t.Fatal("unregistered identifier listed")
	}
}

func TestPermissionsForUser(t *testing.T) {
	inv := setupInventory(t)

	cases := []struct {
		role string
		ids  []string
		want map[string]pkit.MethodAccess
	}{
		{"staff", []string{staffReports}, map[string]pkit.MethodAccess{staffReports: {Find: true}}},
		{"admin", []string{adminReports}, map[string]pkit.MethodAccess{adminReports: {Find: true}}},
		{"staff", []string{staffItemsUpdateOnly}, map[string]pkit.MethodAccess{staffItemsUpdateOnly: {Find: true, Update: true}}},
		{"admin", nil, map[string]pkit.MethodAccess{}},
		{"public", []string{"public::inventory.items::all"}, map[string]pkit.MethodAccess{"public::inventory.items::all": {}}},
	}

	for _, c := range cases {
		got, err := inv.kit.ForUser(c.role, pkit.Permissions(c.ids...))
		expectOK(t, err)

		if !reflect.DeepEqual(got, c.want) {
			t.Fatalf("ForUser(%s, %v): %v", c.role, c.ids, got)
		}
	}

	errorCases := []struct {
		role string
		id   string
		want *pkit.Error
	}{
		{"nobody", "", pkit.ErrUnknownRole},
		{"staff", adminReports, pkit.ErrPermissionRoleMismatch},
		{"staff", "staff::inventory.items::old", pkit.ErrUnknownPermission},
		{"staff", "staff::x", pkit.ErrInvalidInput},
	}

	for _, c := range errorCases {
		ids := pkit.Permissions()
		if c.id != "" {
			ids = pkit.Permissions(c.id)
		}

		_, err := inv.kit.ForUser(c.role, ids)
		expectCode(t, err, c.want)
	}
}

func registryXGrantOnly(t *testing.T, captured *[][]string) (*pkit.Kit, *pkit.Role) {
	t.Helper()

	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")
	items := kit.Module("items").Name("all")

	kit.Module("reports").Name("all").Role(staff).RegisterActions(registryXFindID)
	items.GrantTo("staff::reports::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id"), pkit.Update: pkit.Fields("id", "name")})
	items.Hook(pkit.Find, func(_ context.Context, req pkit.HookRequest) error {
		*captured = append(*captured, slices.Collect(req.Permissions.All()))

		return nil
	})

	return kit, staff
}

func TestPermissionsGrantOnlyNames(t *testing.T) {
	var captured [][]string
	kit, staff := registryXGrantOnly(t, &captured)

	data, err := kit.Validate(context.Background(), pkit.Request{Action: "items", Method: pkit.Update, Role: "staff", Permissions: pkit.Permissions("staff::reports::all"), Data: map[string]any{"id": 1, "name": "x"}})
	expectOK(t, err)

	if !reflect.DeepEqual(data, map[string]any{"id": 1, "name": "x"}) {
		t.Fatalf("data: %v", data)
	}

	access, err := kit.ForUser("staff", pkit.Permissions("staff::reports::all"))
	expectOK(t, err)

	if !reflect.DeepEqual(access, map[string]pkit.MethodAccess{"staff::reports::all": {Find: true}}) {
		t.Fatalf("ForUser: %v", access)
	}

	named, err := kit.Named()
	expectOK(t, err)

	if keys := registryXKeys(named); !slices.Equal(keys, []string{"staff::reports::all"}) {
		t.Fatalf("named: %v", keys)
	}

	if got, want := registryXRole(t, kit, staff), `{"modules":[{"name":"reports","identifier":"reports","actions":`+registryXActions("staff", "reports", "all")+`}]}`; got != want {
		t.Fatalf("ForRole:\n%s\nwant\n%s", got, want)
	}

	_, err = kit.Validate(context.Background(), pkit.Request{Action: "items", Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions("staff::items::all")})
	expectCode(t, err, pkit.ErrUnknownPermission)

	_, err = kit.ForUser("staff", pkit.Permissions("staff::items::all"))
	expectCode(t, err, pkit.ErrUnknownPermission)

	_, err = kit.Validate(context.Background(), pkit.Request{Action: "items", Method: pkit.Find, Role: "staff"})
	expectCode(t, err, pkit.ErrPermissionNotAssigned)

	captured = nil
	_, err = kit.Validate(context.Background(), pkit.Request{Action: "items", Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions("staff::reports::all"), Data: map[string]any{"id": 1}})
	expectOK(t, err)

	if !reflect.DeepEqual(captured, [][]string{{"staff::reports::all"}}) {
		t.Fatalf("captured: %v", captured)
	}
}

var registryXCrudNames = []string{"all", "find", "create", "update", "remove", "update-self"}

func registryXStaffCatalog() (*pkit.Kit, *pkit.Role, *pkit.Role, *pkit.Role) {
	kit := pkit.New(pkit.Config{})
	admin, staff, public := kit.Role("admin"), kit.Role("staff"), kit.Role("public")
	marketing := kit.Module("marketing")

	marketing.Module("dashboard").Name("all").Role(staff).RegisterActions(registryXFindID)
	marketing.Module("dashboard").Name("all").Role(admin).RegisterActions(registryXFindID)

	for _, name := range registryXCrudNames {
		marketing.Module("portals").Name(name).Role(staff).RegisterActions(registryXFindID)
		kit.Module("management").Module("users").Name(name).Role(staff).RegisterActions(registryXFindID)
	}

	kit.Module("management").Module("users").Name("all").Role(admin).RegisterActions(registryXFindID)
	kit.Module("management").Module("audit").Name("all").Role(admin).RegisterActions(registryXFindID)
	kit.Module("management").Module("audit").Name("all").GrantTo("staff::marketing.dashboard::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	return kit, admin, staff, public
}

func TestPermissionsForRoleTree(t *testing.T) {
	kit, admin, staff, public := registryXStaffCatalog()

	wantStaff := `{"modules":[` +
		`{"name":"marketing","identifier":"marketing","actions":[],"modules":[` +
		`{"name":"dashboard","identifier":"dashboard","actions":` + registryXActions("staff", "marketing.dashboard", "all") + `},` +
		`{"name":"portals","identifier":"portals","actions":` + registryXActions("staff", "marketing.portals", registryXCrudNames...) + `}]},` +
		`{"name":"management","identifier":"management","actions":[],"modules":[` +
		`{"name":"users","identifier":"users","actions":` + registryXActions("staff", "management.users", registryXCrudNames...) + `}]}]}`

	if got := registryXRole(t, kit, staff); got != wantStaff {
		t.Fatalf("staff:\n%s\nwant\n%s", got, wantStaff)
	}

	tree, err := kit.ForRole(staff)
	expectOK(t, err)

	total := 0
	var count func([]pkit.RoleModule)
	count = func(modules []pkit.RoleModule) {
		for _, module := range modules {
			total += len(module.Actions)
			count(module.Modules)
		}
	}
	count(tree.Modules)

	if total != 13 {
		t.Fatalf("actions: %d", total)
	}

	wantAdmin := `{"modules":[` +
		`{"name":"marketing","identifier":"marketing","actions":[],"modules":[` +
		`{"name":"dashboard","identifier":"dashboard","actions":` + registryXActions("admin", "marketing.dashboard", "all") + `}]},` +
		`{"name":"management","identifier":"management","actions":[],"modules":[` +
		`{"name":"users","identifier":"users","actions":` + registryXActions("admin", "management.users", "all") + `},` +
		`{"name":"audit","identifier":"audit","actions":` + registryXActions("admin", "management.audit", "all") + `}]}]}`

	if got := registryXRole(t, kit, admin); got != wantAdmin {
		t.Fatalf("admin:\n%s\nwant\n%s", got, wantAdmin)
	}

	if strings.Contains(registryXRole(t, kit, staff), "audit") {
		t.Fatal("staff tree lists the grant-only audit target")
	}

	if got := registryXRole(t, kit, public); got != `{"modules":[]}` {
		t.Fatalf("public: %s", got)
	}

	kit.Module("marketing").Module("dashboard").Name("all").Role(public).RegisterActions(registryXFindID)

	tree, err = kit.ForRole(public)
	expectOK(t, err)

	if got, _ := json.Marshal(tree.Modules[0].Modules[0].Actions); string(got) != registryXActions("public", "marketing.dashboard", "all") {
		t.Fatalf("public after registration: %s", got)
	}

	_, err = kit.ForRole(nil)
	expectCode(t, err, pkit.ErrInvalidInput)

	kit.Module("management").Module("users").Name("all").GrantTo("staff::missing::all").RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	_, err = kit.ForRole(staff)
	expectCode(t, err, pkit.ErrInvalidDefinition)
}

func TestPermissionsForRoleNesting(t *testing.T) {
	kit := pkit.New(pkit.Config{})
	staff := kit.Role("staff")

	kit.Module("reports").Module("monthly").Module("sales").Name("all").Role(staff).RegisterActions(registryXFindID)
	kit.Module("reports").Name("summary").Role(staff).RegisterActions(registryXFindID)
	kit.Module("__proto__").Name("all").Role(staff).RegisterActions(registryXFindID)

	want := `{"modules":[` +
		`{"name":"reports","identifier":"reports","actions":` + registryXActions("staff", "reports", "summary") + `,"modules":[` +
		`{"name":"monthly","identifier":"monthly","actions":[],"modules":[` +
		`{"name":"sales","identifier":"sales","actions":` + registryXActions("staff", "reports.monthly.sales", "all") + `}]}]},` +
		`{"name":"__proto__","identifier":"__proto__","actions":` + registryXActions("staff", "__proto__", "all") + `}]}`

	if got := registryXRole(t, kit, staff); got != want {
		t.Fatalf("ForRole:\n%s\nwant\n%s", got, want)
	}
}

func TestPermissionsForRoleIsolatesInstances(t *testing.T) {
	first, _, firstStaff, _ := registryXStaffCatalog()
	second := pkit.New(pkit.Config{})
	staff := second.Role("staff")

	second.Module("docs").Name("all").Role(staff).RegisterActions(registryXFindID)

	if got, want := registryXRole(t, second, staff), `{"modules":[{"name":"docs","identifier":"docs","actions":`+registryXActions("staff", "docs", "all")+`}]}`; got != want {
		t.Fatalf("second: %s", got)
	}

	if strings.Contains(registryXRole(t, first, firstStaff), "docs") {
		t.Fatal("first kit lists the second kit's module")
	}
}

func TestInstancesShareNothing(t *testing.T) {
	first := setupInventory(t)
	second := pkit.New(pkit.Config{})
	guest := second.Role("guest")

	second.Module("docs").Name("all").Role(guest).RegisterActions(registryXFindID)

	named, err := second.Named()
	expectOK(t, err)

	if keys := registryXKeys(named); !slices.Equal(keys, []string{"guest::docs::all"}) {
		t.Fatalf("second named: %v", keys)
	}

	firstNamed, err := first.kit.Named()
	expectOK(t, err)

	if _, ok := firstNamed["guest::docs::all"]; ok {
		t.Fatal("first kit lists the second kit's permission")
	}

	_, err = second.Validate(context.Background(), pkit.Request{Action: "inventory.items", Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions(staffItemsAll)})
	expectCode(t, err, pkit.ErrUnknownRole)

	expectCode(t, first.validate("docs", pkit.Find, "staff", nil, staffItemsAll), pkit.ErrUnknownAction)
}

func TestInstancesRegisterAfterValidate(t *testing.T) {
	inv := setupInventory(t)

	expectOK(t, inv.validate("inventory.items", pkit.Find, "staff", map[string]any{"id": 1}, staffItemsAll))
	expectCode(t, inv.validate("inventory.audit", pkit.Find, "staff", map[string]any{"id": 1}, "staff::inventory.audit::all"), pkit.ErrUnknownPermission)

	inv.kit.Module("inventory").Module("audit").Name("all").Role(inv.staff).RegisterActions(registryXFindID)

	data, err := inv.kit.Validate(context.Background(), pkit.Request{Action: "inventory.audit", Method: pkit.Find, Role: "staff", Permissions: pkit.Permissions("staff::inventory.audit::all"), Data: map[string]any{"id": 1}})
	expectOK(t, err)

	if !reflect.DeepEqual(data, map[string]any{"id": 1}) {
		t.Fatalf("data: %v", data)
	}

	named, err := inv.kit.Named()
	expectOK(t, err)

	if _, ok := named["staff::inventory.audit::all"]; !ok {
		t.Fatal("named misses the new permission")
	}
}

func TestInstancesRoleDeclaredAfterRegistering(t *testing.T) {
	inv := setupInventory(t)
	auditor := inv.kit.Role("auditor")

	named, err := inv.kit.Named()
	expectOK(t, err)

	if _, ok := named[staffItemsAll]; !ok {
		t.Fatal("existing registration lost")
	}

	inv.kit.Module("inventory").Module("items").Name("all").Role(auditor).RegisterActions(registryXFindID)

	named, err = inv.kit.Named()
	expectOK(t, err)

	if _, ok := named["auditor::inventory.items::all"]; !ok {
		t.Fatal("named misses the auditor permission")
	}

	expectOK(t, inv.validate("inventory.items", pkit.Find, "staff", map[string]any{"id": 1}, staffItemsAll))
}

const (
	registryXAdminLogout     = "admin::account.logout::required"
	registryXSessionsReq     = "staff::account.sessions::required"
	registryXSessionsAll     = "staff::account.sessions::all"
	registryXSupport         = "staff::support::all"
	registryXPublicCatalog   = "public::catalog::all"
	registryXProfileAdminAll = "admin::account.profile::all"
)

type registryXAccount struct {
	kit                  *pkit.Kit
	account              *pkit.ModuleBuilder
	admin, staff, public *pkit.Role
	captured             [][]string
}

func registryXSetupAccount(t *testing.T) *registryXAccount {
	t.Helper()

	a := &registryXAccount{kit: pkit.New(pkit.Config{})}
	a.admin, a.staff, a.public = a.kit.Role("admin"), a.kit.Role("staff"), a.kit.Role("public")
	a.account = a.kit.Module("account")

	logout := a.account.Module("logout").AssignToAllUsers()
	sessions := a.account.Module("sessions")
	sessionsRequired := sessions.AssignToAllUsers()
	sessionsAll := sessions.Name("all")
	profile := a.account.Module("profile").Name("all")
	support := a.kit.Module("support").Name("all")
	catalog := a.kit.Module("catalog").Name("all")

	capture := func(_ context.Context, req pkit.HookRequest) error {
		a.captured = append(a.captured, slices.Collect(req.Permissions.All()))

		return nil
	}

	logout.Role(a.staff).RegisterActions(pkit.Actions{pkit.Create: {Enabled: true, Fields: pkit.Fields()}})
	logout.Role(a.admin).RegisterActions(pkit.Actions{pkit.Create: {Enabled: true, Fields: pkit.Fields()}})
	sessionsRequired.Role(a.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id", "device")}})
	sessionsAll.Role(a.staff).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "device", "userId")},
		pkit.Remove: {Enabled: true, Fields: pkit.Fields("id")},
	})
	profile.Role(a.admin).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	profile.GrantTo(registryXSessionsReq).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
	support.Role(a.staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	sessionsAll.GrantTo(registryXSupport).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id", "device", "userId")})
	catalog.Role(a.public).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})

	sessionsRequired.Role(a.staff).Hook(pkit.Find, capture)
	sessionsAll.Role(a.staff).Hook(pkit.Find, capture)
	catalog.Role(a.public).Hook(pkit.Find, capture)

	expectOK(t, a.kit.Check())

	return a
}

func (a *registryXAccount) validate(action string, method pkit.Method, role string, data map[string]any, permissions ...string) (map[string]any, error) {
	return a.kit.Validate(context.Background(), pkit.Request{Action: action, Method: method, Role: role, Permissions: pkit.Permissions(permissions...), Data: data})
}

func TestRequiredRegistration(t *testing.T) {
	a := registryXSetupAccount(t)

	first := a.account.Module("logout").AssignToAllUsers()

	if a.account.Module("logout").AssignToAllUsers() != first {
		t.Fatal("AssignToAllUsers is not cached")
	}

	kit := pkit.New(pkit.Config{})
	fresh := kit.Module("x")
	fresh.AssignToAllUsers()
	fresh.Name("required")
	registryXMessage(t, kit.Check(), pkit.ErrInvalidDefinition, "reserved: use AssignToAllUsers()")

	hooked := pkit.New(pkit.Config{})
	hooked.Role("staff")
	hooked.Module("x").AssignToAllUsers().Hook(pkit.Find, registryXAllow)

	_, err := hooked.Validate(context.Background(), pkit.Request{Action: "x", Method: pkit.Find, Role: "staff"})
	expectCode(t, err, pkit.ErrValidation)
	expectCode(t, err, pkit.ErrInvalidDefinition)

	var failure *pkit.Error
	if !errors.As(err, &failure) || failure.Message != "registry has invalid definitions" {
		t.Fatalf("validation error: %v", err)
	}
}

func TestRequiredValidate(t *testing.T) {
	a := registryXSetupAccount(t)

	data, err := a.validate("account.logout", pkit.Create, "staff", map[string]any{})
	expectOK(t, err)

	if !reflect.DeepEqual(data, map[string]any{}) {
		t.Fatalf("data: %v", data)
	}

	_, err = a.validate("account.logout", pkit.Create, "admin", nil)
	expectOK(t, err)

	_, err = a.validate("account.logout", pkit.Create, "public", nil)
	expectCode(t, err, pkit.ErrPermissionNotAssigned)

	_, err = a.validate("account.sessions", pkit.Find, "admin", nil)
	expectCode(t, err, pkit.ErrPermissionNotAssigned)

	_, err = a.validate("account.sessions", pkit.Find, "staff", map[string]any{"id": 1, "device": "d"})
	expectOK(t, err)

	_, err = a.validate("account.sessions", pkit.Find, "staff", map[string]any{"id": 1, "userId": 2})
	expectFields(t, err, "userId")

	_, err = a.validate("account.sessions", pkit.Remove, "staff", map[string]any{"id": 1})
	expectCode(t, err, pkit.ErrMethodDisabled)

	_, err = a.validate("account.sessions", pkit.Find, "staff", map[string]any{"id": 1, "userId": 2}, registryXSessionsAll)
	expectOK(t, err)

	_, err = a.validate("account.sessions", pkit.Remove, "staff", map[string]any{"id": 1}, registryXSessionsAll)
	expectOK(t, err)

	_, err = a.validate("account.sessions", pkit.Find, "staff", map[string]any{"id": 1, "userId": 2}, registryXSupport)
	expectFields(t, err, "userId")

	_, err = a.validate("account.sessions", pkit.Find, "staff", map[string]any{"id": 1}, registryXSessionsReq, registryXSessionsAll)
	expectCode(t, err, pkit.ErrUnknownPermission)

	_, err = a.validate("account.sessions", pkit.Find, "staff", map[string]any{"id": 1}, registryXSessionsReq)
	expectCode(t, err, pkit.ErrUnknownPermission)

	_, err = a.validate("account.logout", pkit.Create, "public", nil, "public::account.logout::required")
	expectCode(t, err, pkit.ErrUnknownPermission)

	_, err = a.validate("account.logout", pkit.Create, "staff", nil, registryXAdminLogout)
	expectCode(t, err, pkit.ErrPermissionRoleMismatch)

	_, err = a.validate("account.profile", pkit.Find, "staff", map[string]any{"id": 1})
	expectOK(t, err)

	_, err = a.validate("account.profile", pkit.Find, "staff", map[string]any{"id": 1, "email": "x"})
	expectFields(t, err, "email")

	_, err = a.validate("account.profile", pkit.Find, "staff", map[string]any{"id": 1}, registryXSessionsAll)
	expectCode(t, err, pkit.ErrPermissionNotAssigned)
}

func TestRequiredHookPermissions(t *testing.T) {
	a := registryXSetupAccount(t)

	_, err := a.validate("account.sessions", pkit.Find, "staff", map[string]any{"id": 1})
	expectOK(t, err)

	_, err = a.validate("account.sessions", pkit.Find, "staff", map[string]any{"id": 1}, registryXSessionsAll)
	expectOK(t, err)

	_, err = a.validate("catalog", pkit.Find, "public", map[string]any{"id": 1}, registryXPublicCatalog)
	expectOK(t, err)

	if want := [][]string{nil, {registryXSessionsAll}, {registryXPublicCatalog}}; !reflect.DeepEqual(a.captured, want) {
		t.Fatalf("captured: %#v", a.captured)
	}
}

func TestRequiredViews(t *testing.T) {
	a := registryXSetupAccount(t)

	access, err := a.kit.ForUser("staff", pkit.Permissions())
	expectOK(t, err)

	if len(access) != 0 {
		t.Fatalf("ForUser without rows: %v", access)
	}

	access, err = a.kit.ForUser("staff", pkit.Permissions(registryXSessionsAll))
	expectOK(t, err)

	if !reflect.DeepEqual(access, map[string]pkit.MethodAccess{registryXSessionsAll: {Find: true, Remove: true}}) {
		t.Fatalf("ForUser: %v", access)
	}

	_, err = a.kit.ForUser("staff", pkit.Permissions(registryXSessionsReq))
	expectCode(t, err, pkit.ErrUnknownPermission)

	wantStaff := `{"modules":[` +
		`{"name":"account","identifier":"account","actions":[],"modules":[{"name":"sessions","identifier":"sessions","actions":` + registryXActions("staff", "account.sessions", "all") + `}]},` +
		`{"name":"support","identifier":"support","actions":` + registryXActions("staff", "support", "all") + `}]}`

	if got := registryXRole(t, a.kit, a.staff); got != wantStaff {
		t.Fatalf("staff:\n%s\nwant\n%s", got, wantStaff)
	}

	wantAdmin := `{"modules":[{"name":"account","identifier":"account","actions":[],"modules":[{"name":"profile","identifier":"profile","actions":` + registryXActions("admin", "account.profile", "all") + `}]}]}`

	if got := registryXRole(t, a.kit, a.admin); got != wantAdmin {
		t.Fatalf("admin:\n%s\nwant\n%s", got, wantAdmin)
	}

	named, err := a.kit.Named()
	expectOK(t, err)

	for id := range named {
		if strings.HasSuffix(id, "::required") {
			t.Fatalf("named lists %s", id)
		}
	}

	for _, id := range []string{registryXSessionsAll, registryXSupport, registryXProfileAdminAll} {
		if _, ok := named[id]; !ok {
			t.Fatalf("named misses %s", id)
		}
	}
}
