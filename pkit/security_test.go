package pkit_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/yellyoshua/endpoint-permissions-kit-go/pkit"
)

const (
	securityStaffVault        = "staff::vault::all"
	securityAdminVault        = "admin::vault::all"
	securityStaffAudit        = "staff::audit::all"
	securityStudents          = "management.students"
	securityStudentsAll       = "staff::management.students::all"
	securityStudentsReadOnly  = "staff::management.students::read-only"
	securityStudentsRelated   = "staff::management.students::only-related"
	securityGrades            = "management.students.grades"
	securityGradesAll         = "staff::management.students.grades::all"
	securityStudent           = "management.student"
	securityHostileReadReason = "hostile read"
)

var (
	securityAllMethods    = []pkit.Method{pkit.Find, pkit.Update, pkit.Create, pkit.Remove}
	securityWriteMethods  = []pkit.Method{pkit.Update, pkit.Create, pkit.Remove}
	securityHookedMethods = []pkit.Method{pkit.Find, pkit.Update, pkit.Create}
)

type securityVault struct {
	kit         *pkit.Kit
	executed    []pkit.Method
	data        []map[string]any
	permissions []pkit.PermissionSet
}

func securitySetupVault(t *testing.T, cropper bool) *securityVault {
	t.Helper()

	v := &securityVault{kit: pkit.New(pkit.Config{Cropper: cropper})}
	admin, staff := v.kit.Role("admin"), v.kit.Role("staff")
	v.kit.Role("public")

	vault := v.kit.Module("vault").Name("all")
	audit := v.kit.Module("audit").Name("all")

	vault.Role(staff).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "name")},
		pkit.Update: {Enabled: true, Fields: pkit.Fields("name", "profile.email")},
		pkit.Create: {Enabled: true, Fields: pkit.Fields("name")},
		pkit.Remove: {Enabled: false, Fields: pkit.Fields()},
	})
	vault.Role(admin).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.AllFields},
		pkit.Update: {Enabled: true, Fields: pkit.AllFields},
		pkit.Create: {Enabled: true, Fields: pkit.AllFields},
		pkit.Remove: {Enabled: true, Fields: pkit.Fields("id")},
	})
	audit.Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	vault.GrantTo(securityStaffAudit).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	for _, method := range securityAllMethods {
		vault.Hook(method, func(_ context.Context, req pkit.HookRequest) error {
			v.executed = append(v.executed, method)
			v.data = append(v.data, req.Data)
			v.permissions = append(v.permissions, req.Permissions)

			return nil
		})
	}

	expectOK(t, v.kit.Check())

	return v
}

func securityRun(kit *pkit.Kit, action string, method pkit.Method, role string, data map[string]any, permissions ...string) (map[string]any, error) {
	return kit.Validate(context.Background(), pkit.Request{Action: action, Method: method, Role: role, Permissions: pkit.Permissions(permissions...), Data: data})
}

func (v *securityVault) staff(method pkit.Method, data map[string]any) (map[string]any, error) {
	return securityRun(v.kit, "vault", method, "staff", data, securityStaffVault)
}

func (v *securityVault) admin(method pkit.Method, data map[string]any) (map[string]any, error) {
	return securityRun(v.kit, "vault", method, "admin", data, securityAdminVault)
}

func securityFields(t *testing.T, _ map[string]any, err error, want ...string) {
	t.Helper()
	expectFields(t, err, want...)
}

func TestSecurityIdentity(t *testing.T) {
	v := securitySetupVault(t, false)

	for _, method := range securityAllMethods {
		_, err := securityRun(v.kit, "vault", method, "staff", map[string]any{}, securityAdminVault)
		expectCode(t, err, pkit.ErrPermissionRoleMismatch)

		_, err = securityRun(v.kit, "vault", method, "root", map[string]any{}, securityStaffVault)
		expectCode(t, err, pkit.ErrUnknownRole)

		_, err = securityRun(v.kit, "vault", method, "staff", map[string]any{})
		expectCode(t, err, pkit.ErrPermissionNotAssigned)

		_, err = securityRun(v.kit, "vault", method, "staff", map[string]any{}, "staff::vault::retired")
		expectCode(t, err, pkit.ErrUnknownPermission)
	}

	for _, id := range []string{"staff::vault", "staff::vault::all::extra", "::vault::all", "staff::::all", "staff::vault::*", " staff::vault::all", "staff::vault::all "} {
		data, err := securityRun(v.kit, "vault", pkit.Find, "staff", map[string]any{}, id)

		if data != nil || !(errors.Is(err, pkit.ErrInvalidInput) || errors.Is(err, pkit.ErrUnknownPermission) || errors.Is(err, pkit.ErrPermissionRoleMismatch)) {
			t.Errorf("malformed %q: data %v, err %v", id, data, err)
		}
	}

	_, err := securityRun(v.kit, "vault", pkit.Find, "staff", map[string]any{}, securityStaffVault, "staff::vault::removed")
	expectCode(t, err, pkit.ErrUnknownPermission)

	_, err = securityRun(v.kit, "audit", pkit.Find, "staff", map[string]any{}, securityStaffVault)
	expectCode(t, err, pkit.ErrPermissionNotAssigned)
}

func TestSecurityMethodIsolation(t *testing.T) {
	v := securitySetupVault(t, false)

	_, err := v.staff(pkit.Remove, map[string]any{"id": 1})
	expectCode(t, err, pkit.ErrMethodDisabled)

	for _, method := range securityWriteMethods {
		_, err = securityRun(v.kit, "vault", method, "staff", map[string]any{}, securityStaffAudit)
		expectCode(t, err, pkit.ErrMethodDisabled)
	}

	_, err = v.staff(pkit.Remove, map[string]any{"id": 1, "secret": "s"})
	expectCode(t, err, pkit.ErrMethodDisabled)

	if len(v.executed) != 0 {
		t.Fatalf("hooks ran before the method check: %v", v.executed)
	}

	_, err = v.admin(pkit.Remove, map[string]any{"id": 1})
	expectOK(t, err)

	_, err = v.staff(pkit.Remove, map[string]any{"id": 1})
	expectCode(t, err, pkit.ErrMethodDisabled)
}

func TestSecurityPropertyDenial(t *testing.T) {
	v := securitySetupVault(t, false)

	cases := []struct {
		method pkit.Method
		data   map[string]any
		field  string
	}{
		{pkit.Find, map[string]any{"id": 1, "secret": "s"}, "secret"},
		{pkit.Update, map[string]any{"name": "x", "role": "admin"}, "role"},
		{pkit.Create, map[string]any{"name": "x", "owner": 2}, "owner"},
		{pkit.Update, map[string]any{"Name": "x"}, "Name"},
		{pkit.Update, map[string]any{"NAME": "x"}, "NAME"},
		{pkit.Update, map[string]any{"profile.email": "a@b.c"}, "profile.email"},
		{pkit.Update, map[string]any{"name[0]": "x"}, "name[0]"},
		{pkit.Update, map[string]any{"*": "x"}, "*"},
		{pkit.Update, map[string]any{"profile": map[string]any{"*": "x"}}, "profile.*"},
		{pkit.Update, map[string]any{"profile": map[string]any{"role": "admin"}}, "profile.role"},
		{pkit.Update, map[string]any{"__proto__": map[string]any{"polluted": true}, "name": "x"}, "__proto__.polluted"},
		{pkit.Update, map[string]any{"constructor": "x"}, "constructor"},
		{pkit.Update, map[string]any{"prototype": "x"}, "prototype"},
		{pkit.Update, map[string]any{"items": []any{map[string]any{"secret": "a"}, map[string]any{"secret": "b"}}}, "items.secret"},
		{pkit.Update, map[string]any{"name": "x", "secret": "s"}, "secret"},
	}

	for _, c := range cases {
		data, err := v.staff(c.method, c.data)
		securityFields(t, data, err, c.field)
	}

	data, err := v.admin(pkit.Remove, map[string]any{"id": 1, "cascade": true})
	securityFields(t, data, err, "cascade")

	_, err = v.staff(pkit.Update, map[string]any{"profile": map[string]any{"email": "a@b.c"}})
	expectOK(t, err)

	cycle := map[string]any{}
	cycle["loop"] = cycle
	data, err = v.staff(pkit.Update, map[string]any{"name": "x", "escalation": cycle})
	securityFields(t, data, err, "escalation.loop")

	self := map[string]any{"name": "x"}
	self["self"] = self
	data, err = v.staff(pkit.Update, self)

	if data != nil {
		t.Fatalf("self reference returned data: %v", data)
	}

	expectCode(t, err, pkit.ErrPropertiesNotAllowed)
}

func TestSecurityCropper(t *testing.T) {
	v := securitySetupVault(t, true)

	cases := []struct {
		method pkit.Method
		data   map[string]any
		want   map[string]any
	}{
		{pkit.Find, map[string]any{"id": 1, "secret": "s"}, map[string]any{"id": 1}},
		{pkit.Update, map[string]any{"name": "x", "role": "admin"}, map[string]any{"name": "x"}},
		{pkit.Create, map[string]any{"name": "x", "owner": 2}, map[string]any{"name": "x"}},
	}

	for _, c := range cases {
		got, err := v.staff(c.method, c.data)
		expectOK(t, err)

		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.method, got, c.want)
		}
	}

	if want := []map[string]any{{"id": 1}, {"name": "x"}, {"name": "x"}}; !reflect.DeepEqual(v.data, want) {
		t.Fatalf("hooks saw %v, want %v", v.data, want)
	}

	hostile := map[string]any{
		"__proto__": map[string]any{"polluted": true},
		"name":      "x",
		"role":      "admin",
		"profile":   map[string]any{"email": "a@b.c", "role": "admin"},
	}
	got, err := v.staff(pkit.Update, hostile)
	expectOK(t, err)

	if want := (map[string]any{"name": "x", "profile": map[string]any{"email": "a@b.c"}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("hostile crop: %v", got)
	}

	profile := map[string]any{"email": "a@b.c", "role": "admin"}
	data := map[string]any{"name": "x", "role": "admin", "profile": profile, "items": []any{map[string]any{"secret": "s"}}}
	_, err = v.staff(pkit.Update, data)
	expectOK(t, err)

	want := map[string]any{"name": "x", "role": "admin", "profile": map[string]any{"email": "a@b.c", "role": "admin"}, "items": []any{map[string]any{"secret": "s"}}}
	if !reflect.DeepEqual(data, want) || profile["role"] != "admin" {
		t.Fatalf("crop mutated the request data: %v", data)
	}

	_, err = v.staff(pkit.Remove, map[string]any{"id": 1})
	expectCode(t, err, pkit.ErrMethodDisabled)
}

func TestSecurityHostileInput(t *testing.T) {
	cropping := securitySetupVault(t, true)
	deep := map[string]any{}
	node := deep

	for range 20000 {
		next := map[string]any{}
		node["next"] = next
		node = next
	}

	node["leaf"] = 1

	data, err := cropping.staff(pkit.Update, map[string]any{"name": "x", "deep": deep})

	if data != nil {
		t.Fatalf("deep payload returned data")
	}

	expectCode(t, err, pkit.ErrValidation)

	v := securitySetupVault(t, false)

	for _, method := range []pkit.Method{"delete", "list", "__proto__", "constructor", "FIND", ""} {
		_, err = v.staff(method, map[string]any{})
		expectCode(t, err, pkit.ErrInvalidInput)
	}

	_, err = securityRun(v.kit, "ghost", pkit.Find, "staff", map[string]any{}, securityStaffVault)
	expectCode(t, err, pkit.ErrUnknownAction)
}

func TestSecurityHooks(t *testing.T) {
	for _, method := range securityHookedMethods {
		kit := pkit.New(pkit.Config{})
		staff := kit.Role("staff")
		vault := kit.Module("vault").Name("all")
		vault.Role(staff).RegisterActions(pkit.Actions{
			pkit.Find:   {Enabled: true, Fields: pkit.Fields("id")},
			pkit.Update: {Enabled: true, Fields: pkit.Fields("id")},
			pkit.Create: {Enabled: true, Fields: pkit.Fields("id")},
		})
		vault.Hook(method, func(context.Context, pkit.HookRequest) error {
			return errors.New(securityHostileReadReason)
		})

		data, err := securityRun(kit, "vault", method, "staff", map[string]any{"id": 1}, securityStaffVault)

		if data != nil {
			t.Fatalf("%s: failed hook returned data", method)
		}

		expectCode(t, err, pkit.ErrHookFailed)
	}

	v := securitySetupVault(t, false)

	_, err := v.staff(pkit.Update, map[string]any{"role": "admin"})
	expectCode(t, err, pkit.ErrPropertiesNotAllowed)

	if len(v.executed) != 0 {
		t.Fatalf("hooks ran on denied properties: %v", v.executed)
	}

	_, err = securityRun(v.kit, "vault", pkit.Find, "staff", map[string]any{"id": 1}, securityStaffAudit)
	expectOK(t, err)

	if got := slices.Collect(v.permissions[0].All()); !slices.Equal(got, []string{securityStaffAudit}) {
		t.Fatalf("hook permissions: %v", got)
	}
}

func TestSecurityRegistrationHardening(t *testing.T) {
	for _, paths := range [][]string{{"*"}, {"*.name"}, {"*.*"}, {"name[0]"}, {"name..first"}, {"name."}, {".name"}, {"id", "id"}, {""}} {
		kit := pkit.New(pkit.Config{})
		kit.Module("vault").Name("all").Role(kit.Role("staff")).RegisterActions(pkit.Actions{pkit.Update: {Enabled: true, Fields: pkit.Fields(paths...)}})

		if err := kit.Check(); !errors.Is(err, pkit.ErrInvalidDefinition) {
			t.Errorf("paths %q: got %v", paths, err)
		}
	}

	wide := pkit.New(pkit.Config{})
	wide.Role("staff")
	wide.Module("vault").Name("all").GrantTo(securityStaffAudit).RegisterActions(pkit.Grants{pkit.Find: pkit.AllFields})

	if err := wide.Check(); !errors.Is(err, pkit.ErrInvalidDefinition) || !strings.Contains(err.Error(), "list its properties explicitly") {
		t.Fatalf("wildcard grant: %v", err)
	}

	self := pkit.New(pkit.Config{})
	self.Role("staff")
	self.Module("vault").Name("all").GrantTo(securityStaffVault).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	if err := self.Check(); !errors.Is(err, pkit.ErrInvalidDefinition) || !strings.Contains(err.Error(), "references its own permission") {
		t.Fatalf("self grant: %v", err)
	}

	name := pkit.New(pkit.Config{})
	name.Module("vault").Name("*")
	expectCode(t, name.Check(), pkit.ErrInvalidDefinition)

	role := pkit.New(pkit.Config{})
	role.Module("vault").Name("all").Role(role.Role("*"))
	expectCode(t, role.Check(), pkit.ErrInvalidDefinition)
}

func securitySetupStudents(t *testing.T) *pkit.Kit {
	t.Helper()

	kit := pkit.New(pkit.Config{})
	kit.Role("admin")
	staff := kit.Role("staff")
	students := kit.Module("management").Module("students")

	students.Name("all").Role(staff).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.AllFields},
		pkit.Update: {Enabled: true, Fields: pkit.AllFields},
		pkit.Create: {Enabled: true, Fields: pkit.AllFields},
		pkit.Remove: {Enabled: true, Fields: pkit.Fields("id")},
	})
	students.Name("read-only").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id", "name", "grade")}})
	students.Name("only-related").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id", "name")}})
	kit.Module("management").Module("students").Module("grades").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	kit.Module("management").Module("student").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})

	expectOK(t, kit.Check())

	return kit
}

func securitySetupLibrary(t *testing.T, ambiguous bool) *pkit.Kit {
	t.Helper()

	kit := pkit.New(pkit.Config{})
	kit.Role("admin")
	staff := kit.Role("staff")
	library := kit.Module("library")

	library.Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.AllFields}})
	library.Name("restricted").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	kit.Module("audit").Name("all").Role(staff).RegisterActions(pkit.Actions{pkit.Find: {Enabled: true, Fields: pkit.Fields("id")}})
	library.Name("all").GrantTo(securityStaffAudit).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})

	if ambiguous {
		library.Name("restricted").GrantTo(securityStaffAudit).RegisterActions(pkit.Grants{pkit.Find: pkit.Fields("id")})
	}

	expectOK(t, kit.Check())

	return kit
}

func TestSecurityNameResolution(t *testing.T) {
	kit := securitySetupStudents(t)

	denied := []struct {
		action      string
		permissions []string
		want        *pkit.Error
	}{
		{securityStudents, []string{securityStudentsAll, securityStudentsRelated}, pkit.ErrAmbiguousPermission},
		{securityGrades, []string{securityGradesAll, securityStudentsAll, securityStudentsRelated}, pkit.ErrAmbiguousPermission},
		{securityStudents, []string{securityGradesAll}, pkit.ErrPermissionNotAssigned},
		{securityGrades, []string{securityStudentsAll}, pkit.ErrPermissionNotAssigned},
		{securityStudent, []string{securityStudentsAll}, pkit.ErrPermissionNotAssigned},
		{securityStudents, nil, pkit.ErrPermissionNotAssigned},
	}

	for _, c := range denied {
		data, err := securityRun(kit, c.action, pkit.Find, "staff", nil, c.permissions...)

		if data != nil {
			t.Errorf("%s %v returned data", c.action, c.permissions)
		}

		expectCode(t, err, c.want)
	}

	_, err := securityRun(kit, securityStudents, pkit.Update, "staff", map[string]any{"name": "x"}, securityStudentsAll)
	expectOK(t, err)

	_, err = securityRun(kit, securityStudents, pkit.Find, "staff", map[string]any{"grade": "A"}, securityStudentsReadOnly)
	expectOK(t, err)

	_, err = securityRun(kit, securityStudents, pkit.Update, "staff", map[string]any{"name": "x"}, securityStudentsReadOnly)
	expectCode(t, err, pkit.ErrMethodDisabled)

	_, err = securityRun(kit, securityStudents, pkit.Find, "staff", map[string]any{"name": "x"}, securityStudentsRelated)
	expectOK(t, err)

	_, err = securityRun(kit, securityStudents, pkit.Find, "staff", map[string]any{"grade": "A"}, securityStudentsRelated)
	expectCode(t, err, pkit.ErrPropertiesNotAllowed)

	data, err := securityRun(securitySetupLibrary(t, false), "library", pkit.Find, "staff", map[string]any{"id": 1}, securityStaffAudit)
	expectOK(t, err)

	if !reflect.DeepEqual(data, map[string]any{"id": 1}) {
		t.Fatalf("single grant: %v", data)
	}

	data, err = securityRun(securitySetupLibrary(t, true), "library", pkit.Find, "staff", map[string]any{"id": 1}, securityStaffAudit)

	if data != nil {
		t.Fatalf("ambiguous grant returned data")
	}

	expectCode(t, err, pkit.ErrAmbiguousPermission)

	access, err := kit.ForUser("staff", pkit.Permissions(securityStudentsReadOnly))
	expectOK(t, err)

	if !reflect.DeepEqual(access, map[string]pkit.MethodAccess{securityStudentsReadOnly: {Find: true}}) {
		t.Fatalf("ForUser: %v", access)
	}

	_, err = securityRun(kit, securityStudents, pkit.Find, "staff", nil, securityStudentsReadOnly)
	expectOK(t, err)

	_, err = kit.ForUser("staff", pkit.Permissions(securityStudentsAll, securityStudentsRelated))
	expectCode(t, err, pkit.ErrAmbiguousPermission)
}

func TestSecurityViews(t *testing.T) {
	v := securitySetupVault(t, false)

	access, err := v.kit.ForUser("staff", pkit.Permissions(securityStaffVault))
	expectOK(t, err)

	for id := range access {
		if !strings.HasPrefix(id, "staff::") {
			t.Fatalf("ForUser exposed %s", id)
		}
	}

	if access[securityStaffVault] != (pkit.MethodAccess{Find: true, Update: true, Create: true, Remove: false}) {
		t.Fatalf("ForUser: %v", access)
	}

	_, err = v.kit.ForUser("staff", pkit.Permissions(securityAdminVault))
	expectCode(t, err, pkit.ErrPermissionRoleMismatch)

	_, err = v.kit.ForUser("root", pkit.Permissions())
	expectCode(t, err, pkit.ErrUnknownRole)

	named, err := v.kit.Named()
	expectOK(t, err)

	delete(named, securityStaffVault)
	named[securityStaffAudit][pkit.Remove] = pkit.Action{Enabled: true, Fields: pkit.AllFields}
	access[securityStaffVault] = pkit.MethodAccess{Remove: true}

	again, err := v.kit.Named()
	expectOK(t, err)

	if _, ok := again[securityStaffVault]; !ok {
		t.Fatal("deleting from a Named result changed the catalog")
	}

	if _, ok := again[securityStaffAudit][pkit.Remove]; ok {
		t.Fatal("writing to a Named result changed the catalog")
	}

	_, err = v.staff(pkit.Remove, map[string]any{"id": 1})
	expectCode(t, err, pkit.ErrMethodDisabled)
}
